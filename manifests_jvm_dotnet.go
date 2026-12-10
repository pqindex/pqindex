package main

import (
	"encoding/xml"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// ---- Maven ----

type pomProject struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
	Parent     struct {
		GroupID    string `xml:"groupId"`
		ArtifactID string `xml:"artifactId"`
		Version    string `xml:"version"`
	} `xml:"parent"`
	Properties struct {
		Any []struct {
			XMLName xml.Name
			Value   string `xml:",chardata"`
		} `xml:",any"`
	} `xml:"properties"`
	Dependencies []pomDep `xml:"dependencies>dependency"`
	Managed      []pomDep `xml:"dependencyManagement>dependencies>dependency"`
	Repositories []struct {
		ID  string `xml:"id"`
		URL string `xml:"url"`
	} `xml:"repositories>repository"`
}

type pomDep struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
	Scope      string `xml:"scope"`
	Type       string `xml:"type"`
}

func readPom(file string) (*pomProject, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var p pomProject
	if err := xmlUnmarshal(b, &p); err != nil {
		return nil, err
	}
	if p.GroupID == "" {
		p.GroupID = p.Parent.GroupID
	}
	if p.Version == "" {
		p.Version = p.Parent.Version
	}
	return &p, nil
}

func pomCoordinates(file string) (string, string) {
	p, err := readPom(file)
	if err != nil || p.ArtifactID == "" {
		return "", ""
	}
	return p.GroupID + ":" + p.ArtifactID, p.Version
}

var mavenProp = regexp.MustCompile(`\$\{([^}]+)\}`)

func (s *Scanner) parsePom(dir string) {
	file := filepath.Join(dir, "pom.xml")
	p, err := readPom(file)
	if err != nil {
		s.Warn("could not read " + s.rel(file) + ": " + err.Error())
		return
	}
	man := s.rel(file)
	props := map[string]string{"project.version": p.Version, "project.groupId": p.GroupID}
	for _, a := range p.Properties.Any {
		props[a.XMLName.Local] = strings.TrimSpace(a.Value)
		s.setMvnProp(a.XMLName.Local, strings.TrimSpace(a.Value))
	}
	if p.Parent.ArtifactID != "" && mvnExact(p.Parent.Version) {
		// Kept for the resolver: if no module of this repo is that parent, its managed versions and properties apply.
		s.mvnBoms = append(s.mvnBoms, [3]string{p.Parent.GroupID, p.Parent.ArtifactID, p.Parent.Version})
	}
	resolve := func(v string) string {
		return mavenProp.ReplaceAllStringFunc(v, func(m string) string {
			if r, ok := props[m[2:len(m)-1]]; ok {
				return r
			}
			return m
		})
	}
	for _, r := range p.Repositories {
		h := hostOf(r.URL)
		if h != "" && h != "repo.maven.apache.org" && h != "repo1.maven.org" {
			s.Warn(man + " declares repository " + originOf(r.URL) + "; Maven does not say which artifacts come from it — use --private to mark them")
		}
	}
	if dir != s.Root && p.ArtifactID != "" {
		s.add(Dep{Ecosystem: "maven", Name: p.GroupID + ":" + p.ArtifactID, Version: p.Version, exact: true,
			Visibility: "private", PrivateReason: "local Maven module", Manifest: man, SourceDir: dir})
	}
	managed := map[string]string{}
	for _, d := range p.Managed {
		if strings.EqualFold(d.Scope, "import") && (d.Type == "pom" || d.Type == "") {
			if v := resolve(d.Version); mvnExact(v) {
				s.mvnBoms = append(s.mvnBoms, [3]string{resolve(d.GroupID), resolve(d.ArtifactID), v})
			}
			continue
		}
		managed[d.GroupID+":"+d.ArtifactID] = resolve(d.Version)
		if v := resolve(d.Version); v != "" && !strings.ContainsAny(v, "[(,$") {
			if s.mvnManaged == nil {
				s.mvnManaged = map[string]string{}
			}
			s.mvnManaged[resolve(d.GroupID)+":"+resolve(d.ArtifactID)] = v
		}
	}
	for _, md := range p.Dependencies {
		ga := resolve(md.GroupID) + ":" + resolve(md.ArtifactID)
		v := resolve(md.Version)
		if v == "" {
			v = managed[ga]
		}
		d := Dep{Ecosystem: "maven", Name: ga, Version: v, exact: v != "" && !strings.ContainsAny(v, "[(,$"),
			Direct: true, Manifest: man}
		g := resolve(md.GroupID)
		if own := p.GroupID; own != "" && strings.Count(own, ".") >= 1 && (g == own || strings.HasPrefix(g, own+".")) {
			d.Visibility, d.PrivateReason = "private", "same groupId as this project ("+own+")"
		}
		s.add(d)
	}
}

// ---- NuGet ----

type csproj struct {
	Props []struct {
		Any []struct {
			XMLName xml.Name
			Value   string `xml:",chardata"`
		} `xml:",any"`
	} `xml:"PropertyGroup"`
	Items []struct {
		Refs []struct {
			Include string `xml:"Include,attr"`
			Update  string `xml:"Update,attr"`
			Version string `xml:"Version,attr"`
			VerElem string `xml:"Version"`
		} `xml:"PackageReference"`
	} `xml:"ItemGroup"`
}

func (s *Scanner) parseCsproj(file string) {
	b, err := os.ReadFile(file)
	if err != nil {
		return
	}
	var p csproj
	if err := xmlUnmarshal(b, &p); err != nil {
		s.Warn("could not read " + s.rel(file) + ": " + err.Error())
		return
	}
	for _, pg := range p.Props {
		for _, a := range pg.Any {
			s.setMSBuildProp(a.XMLName.Local, strings.TrimSpace(a.Value))
		}
	}
	shared := strings.HasPrefix(filepath.Base(file), "Directory.") // Directory.Build.props / .targets
	for _, ig := range p.Items {
		for _, r := range ig.Refs {
			name := r.Include
			if r.Update != "" && (name == "" || shared) {
				// <PackageReference Update="X" Version="1.2" />: sets the version of a reference made elsewhere
				v := r.Version
				if v == "" {
					v = strings.TrimSpace(r.VerElem)
				}
				if s.nugetCentral == nil {
					s.nugetCentral = map[string]string{}
				}
				if _, set := s.nugetCentral[normName("nuget", r.Update)]; !set && v != "" {
					s.nugetCentral[normName("nuget", r.Update)] = v
				}
				continue
			}
			v := r.Version
			if v == "" {
				v = strings.TrimSpace(r.VerElem)
			}
			if name != "" {
				s.add(Dep{Ecosystem: "nuget", Name: name, Version: v, exact: extractVersion(v) == v && v != "",
					Direct: true, Manifest: s.rel(file)})
			}
		}
	}
}

func (s *Scanner) noteNugetConfig(file string) {
	b, err := os.ReadFile(file)
	if err != nil {
		return
	}
	var cfg struct {
		Sources []struct {
			Key   string `xml:"key,attr"`
			Value string `xml:"value,attr"`
		} `xml:"packageSources>add"`
	}
	if xmlUnmarshal(b, &cfg) != nil {
		return
	}
	for _, src := range cfg.Sources {
		if h := hostOf(src.Value); h != "" && h != "api.nuget.org" && h != "www.nuget.org" {
			s.Warn(s.rel(file) + " adds package source " + src.Key + " (" + originOf(src.Value) +
				"); NuGet does not record which packages come from it — use --private to mark them")
		}
	}
}
