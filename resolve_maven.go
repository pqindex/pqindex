package main

import (
	"encoding/xml"
	"regexp"
	"strings"
	"sync"
)

// Maven, approximately: each artifact's POM from Maven Central, with its parent chain (properties, inherited
// dependencies and dependencyManagement) and imported BOMs applied; compile and runtime dependencies that are not
// optional; exclusions honoured along each path; nearest wins, as in Maven (Gradle picks the highest version instead,
// so Gradle trees are approximate). The repo's own dependencyManagement overrides versions everywhere, as Maven does.

type mvnDep struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
	Scope      string `xml:"scope"`
	Type       string `xml:"type"`
	Optional   string `xml:"optional"`
	Exclusions []struct {
		GroupID    string `xml:"groupId"`
		ArtifactID string `xml:"artifactId"`
	} `xml:"exclusions>exclusion"`
}

type mvnPom struct {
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
	Dependencies []mvnDep `xml:"dependencies>dependency"`
	Managed      []mvnDep `xml:"dependencyManagement>dependencies>dependency"`
}

type mvnEffective struct {
	props   map[string]string
	managed map[string]string // groupId:artifactId → version
	deps    []mvnDep          // interpolated, versions filled from dependencyManagement
}

var (
	mvnMu    sync.Mutex
	mvnCache = map[string]*mvnEffective{}
	mvnProp  = regexp.MustCompile(`\$\{([^}]+)\}`)
)

func mvnURL(g, a, v string) string {
	return mavenBase + strings.ReplaceAll(g, ".", "/") + "/" + a + "/" + v + "/" + a + "-" + v + ".pom"
}

// mvnEffectivePom builds the parts of an artifact's effective POM the resolver needs. nil: not found or unreadable.
func mvnEffectivePom(g, a, v string, depth int) *mvnEffective {
	key := g + ":" + a + ":" + v
	mvnMu.Lock()
	e, done := mvnCache[key]
	mvnMu.Unlock()
	if done || depth > 10 {
		return e
	}
	defer func() { mvnMu.Lock(); mvnCache[key] = e; mvnMu.Unlock() }()
	b, err := mvnGet(g, strings.ReplaceAll(g, ".", "/")+"/"+a+"/"+v+"/"+a+"-"+v+".pom", true)
	if err != nil {
		return nil
	}
	var p mvnPom
	if xmlUnmarshal(b, &p) != nil {
		return nil
	}
	e = &mvnEffective{props: map[string]string{}, managed: map[string]string{}}
	if p.Parent.ArtifactID != "" {
		if pe := mvnEffectivePom(p.Parent.GroupID, p.Parent.ArtifactID, p.Parent.Version, depth+1); pe != nil {
			for k, val := range pe.props {
				e.props[k] = val
			}
			for k, val := range pe.managed {
				e.managed[k] = val
			}
			e.deps = append(e.deps, pe.deps...)
		}
	}
	if p.GroupID == "" {
		p.GroupID = p.Parent.GroupID
	}
	if p.Version == "" {
		p.Version = p.Parent.Version
	}
	for _, x := range p.Properties.Any {
		e.props[x.XMLName.Local] = strings.TrimSpace(x.Value)
	}
	for k, val := range map[string]string{"project.version": p.Version, "pom.version": p.Version, "version": p.Version,
		"project.groupId": p.GroupID, "project.artifactId": p.ArtifactID, "project.parent.version": p.Parent.Version} {
		e.props[k] = val
	}
	in := func(s string) string {
		for i := 0; i < 5 && strings.Contains(s, "${"); i++ {
			s = mvnProp.ReplaceAllStringFunc(s, func(m string) string {
				if r, ok := e.props[m[2:len(m)-1]]; ok {
					return r
				}
				return m
			})
		}
		return strings.TrimSpace(s)
	}
	for _, m := range p.Managed {
		ga, ver := in(m.GroupID)+":"+in(m.ArtifactID), in(m.Version)
		if m.Scope == "import" && m.Type == "pom" { // a BOM: its managed versions, unless this POM names them itself
			if be := mvnEffectivePom(in(m.GroupID), in(m.ArtifactID), ver, depth+1); be != nil {
				for k, val := range be.managed {
					if _, set := e.managed[k]; !set {
						e.managed[k] = val
					}
				}
			}
			continue
		}
		e.managed[ga] = ver
	}
	for _, d := range p.Dependencies {
		d.GroupID, d.ArtifactID, d.Version, d.Scope = in(d.GroupID), in(d.ArtifactID), in(d.Version), in(d.Scope)
		e.deps = append(e.deps, d)
	}
	for i := range e.deps {
		if e.deps[i].Version == "" {
			e.deps[i].Version = e.managed[e.deps[i].GroupID+":"+e.deps[i].ArtifactID]
		}
	}
	return e
}

func mvnExact(v string) bool { return v != "" && !strings.ContainsAny(v, "[](),$") }

type mvnNode struct {
	ga, version string
	excl        map[string]bool // groupId:artifactId, groupId:*, *:*
	dev         bool
}

func excluded(excl map[string]bool, g, a string) bool {
	return excl[g+":"+a] || excl[g+":*"] || excl["*:*"]
}

func (s *Scanner) resolveMaven(directs []*Dep) bool {
	ok := true
	s.prepareMaven()
	resolved := map[string]bool{}
	var level []mvnNode
	for _, d := range directs {
		resolved[d.Name] = true
		if s.gradleOwnModule(d.Name, d.Version) {
			d.Visibility, d.PrivateReason = "private", "a module of this Gradle build"
			continue
		}
		v := d.Version
		if !d.exact || !mvnExact(v) || strings.HasSuffix(v, "+") {
			v = s.mvnFill(d.Name, v)
		}
		if v == "" && d.Version == "" {
			if _, missing := mvnMissing.Load(mvnMetaPath(d.Name)); missing {
				resolveDebug("maven", "in no public repository (left unchecked)", d.Name, "", d.Manifest)
				continue
			}
		}
		if !mvnExact(v) {
			ok = false // a version the manifest leaves to a property, BOM or range this scan can't see
			resolveDebug("maven", "inexact version", d.Name, d.Version, d.Manifest)
			continue
		}
		if v != d.Version || !d.exact {
			d.Version, d.exact, d.versions = v, true, []string{v}
		}
		level = append(level, mvnNode{d.Name, v, map[string]bool{}, d.Dev})
	}
	for depth := 0; depth < resolveMaxDepth && len(level) > 0 && len(resolved) < resolveMaxPackages; depth++ {
		effs := make([]*mvnEffective, len(level))
		var wg sync.WaitGroup
		sem := make(chan struct{}, 8)
		for i, n := range level {
			wg.Add(1)
			go func(i int, n mvnNode) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				g, a, _ := strings.Cut(n.ga, ":")
				effs[i] = mvnEffectivePom(g, a, n.version, 0)
			}(i, n)
		}
		wg.Wait()
		var next []mvnNode
		for i, n := range level {
			e := effs[i]
			if e == nil {
				if depth == 0 && mvnPomMissing(level[i].ga, level[i].version) {
					resolveDebug("maven", "in no public repository (left unchecked)", level[i].ga, level[i].version, "")
				} else if depth == 0 {
					ok = false
					resolveDebug("maven", "pom not fetched", level[i].ga, level[i].version, "")
				}
				continue
			}
			for _, d := range e.deps {
				scope := strings.ToLower(d.Scope)
				if scope != "" && scope != "compile" && scope != "runtime" || strings.EqualFold(d.Optional, "true") || d.Type == "pom" {
					continue
				}
				ga := d.GroupID + ":" + d.ArtifactID
				if resolved[ga] || excluded(n.excl, d.GroupID, d.ArtifactID) {
					continue
				}
				v := d.Version
				if m := s.mvnManaged[ga]; m != "" {
					v = m
				}
				if !mvnExact(v) && strings.ContainsAny(v, "[(") && !strings.Contains(v, "$") {
					v = mvnDynamic(ga, v)
				}
				if !mvnExact(v) {
					continue
				}
				resolved[ga] = true
				s.add(Dep{Ecosystem: "maven", Name: ga, Version: v, exact: true, Dev: n.dev, Manifest: "resolved from Maven Central"})
				excl := map[string]bool{}
				for k := range n.excl {
					excl[k] = true
				}
				for _, x := range d.Exclusions {
					excl[x.GroupID+":"+x.ArtifactID] = true
				}
				next = append(next, mvnNode{ga, v, excl, n.dev})
			}
		}
		level = next
	}
	return ok
}
