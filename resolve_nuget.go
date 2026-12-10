package main

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"sync"
)

// NuGet, approximately: each package's .nuspec from nuget.org; the dependency group for the newest .NET target it
// declares (net9.0 … net6.0, then netstandard2.1/2.0, then the group with no target); NuGet's own rule of the lowest
// version a range allows; nearest wins. Central package management (Directory.Packages.props) supplies versions that
// project files leave out.

var nugetBase = "https://api.nuget.org/v3-flatcontainer/"

type nuspec struct {
	Groups []struct {
		Target string `xml:"targetFramework,attr"`
		Deps   []struct {
			ID      string `xml:"id,attr"`
			Version string `xml:"version,attr"`
		} `xml:"dependency"`
	} `xml:"metadata>dependencies>group"`
	Flat []struct {
		ID      string `xml:"id,attr"`
		Version string `xml:"version,attr"`
	} `xml:"metadata>dependencies>dependency"`
}

var tfmOrder = []string{"net9.0", "net8.0", "net7.0", "net6.0", "net5.0", "netstandard2.1", "netstandard2.0", ""}

// nugetLowest is the version NuGet picks for a range: its lower bound ("1.2.3", "[1.2.3, )", "[1.2.3]", "(, 2.0)" → "").
func nugetLowest(r string) string {
	r = strings.TrimSpace(r)
	if r == "" || strings.HasPrefix(r, "(,") || strings.HasPrefix(r, "(") && !strings.Contains(r, ",") {
		return ""
	}
	r = strings.TrimLeft(r, "[(")
	lo, _, _ := strings.Cut(r, ",")
	lo = strings.TrimSpace(strings.TrimRight(lo, "])"))
	if strings.Contains(lo, "*") {
		return ""
	}
	return lo
}

func nugetDeps(id, v string) ([][2]string, bool) {
	lid, lv := strings.ToLower(id), strings.ToLower(v)
	b, err := fetchCached(nugetBase+lid+"/"+lv+"/"+lid+".nuspec", true)
	if err != nil {
		if strings.Contains(err.Error(), "404") {
			nugetMissing.Store(normName("nuget", id), true)
		}
		return nil, false
	}
	var n nuspec
	if xmlUnmarshal(b, &n) != nil {
		return nil, false
	}
	var out [][2]string
	if len(n.Groups) == 0 {
		for _, d := range n.Flat {
			out = append(out, [2]string{d.ID, d.Version})
		}
		return out, true
	}
	for _, tfm := range tfmOrder {
		for _, g := range n.Groups {
			if strings.EqualFold(strings.TrimPrefix(strings.ToLower(g.Target), "."), tfm) {
				for _, d := range g.Deps {
					out = append(out, [2]string{d.ID, d.Version})
				}
				return out, true
			}
		}
	}
	for _, d := range n.Groups[0].Deps { // only older or platform-specific targets: take the first
		out = append(out, [2]string{d.ID, d.Version})
	}
	return out, true
}

type nugetNode struct {
	id, version string
	dev         bool
}

func (s *Scanner) resolveNuGet(directs []*Dep) bool {
	ok := true
	resolved := map[string]string{} // name → version; "direct" pins win over anything found below them
	direct := map[string]bool{}
	var level []nugetNode
	for _, d := range directs {
		direct[d.Name] = true
		if nugetSDKProvided[d.Name] {
			continue // the .NET SDK supplies it (an implicit framework reference), not nuget.org
		}
		if strings.Contains(d.Name, "$(") {
			ok = false
			resolveDebug("nuget", "name built from a property", d.Name, d.Version, d.Manifest)
			continue
		}
		spec := s.msbuildInterpolate(d.Version)
		if spec == "" {
			spec = s.nugetCentral[d.Name]
		}
		v := nugetLowest(spec)
		switch {
		case v == "" && strings.Contains(spec, "*"):
			v = nugetFloat(d.Name, spec)
		case v == "" && spec == "":
			// NuGet's own rule for a reference with no version: the lowest version available (warning NU1604).
			v = nugetFloat(d.Name, "lowest")
			resolveDebug("nuget", "no version declared; lowest available used", d.Name, v, d.Manifest)
		}
		if strings.Contains(v, "$(") {
			v = "" // a property the repo's files don't set
		}
		if v == "" {
			if _, missing := nugetMissing.Load(d.Name); missing {
				resolveDebug("nuget", "not on nuget.org (left unchecked)", d.Name, d.Version, d.Manifest)
				continue
			}
			ok = false
			resolveDebug("nuget", "no version", d.Name, d.Version, d.Manifest)
			continue
		}
		if v != d.Version {
			s.add(Dep{Ecosystem: "nuget", Name: d.Name, Version: v, exact: true, Direct: true, Dev: d.Dev, Manifest: d.Manifest})
		}
		resolved[d.Name] = v
		level = append(level, nugetNode{d.Name, v, d.Dev})
	}
	for depth := 0; depth < resolveMaxDepth*2 && len(level) > 0 && len(resolved) < resolveMaxPackages; depth++ {
		deps := make([][][2]string, len(level))
		found := make([]bool, len(level))
		var wg sync.WaitGroup
		sem := make(chan struct{}, 8)
		for i, n := range level {
			wg.Add(1)
			go func(i int, n nugetNode) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				deps[i], found[i] = nugetDeps(n.id, n.version)
			}(i, n)
		}
		wg.Wait()
		var next []nugetNode
		for i, n := range level {
			if _, missing := nugetMissing.Load(n.id); !found[i] && depth == 0 && missing {
				resolveDebug("nuget", "not on nuget.org (left unchecked)", n.id, n.version, "")
				continue
			}
			if !found[i] {
				if depth == 0 {
					ok = false
					resolveDebug("nuget", "nuspec not fetched", n.id, n.version, "")
				}
				continue
			}
			for _, d := range deps[i] {
				name, v := normName("nuget", d[0]), nugetLowest(d[1])
				if v == "" || direct[name] {
					continue
				}
				// Packages reached by several paths get the highest of the minimum versions asked for (NuGet's rule
				// for "cousins"); a raise is walked again, since the newer version may depend on different packages.
				if have, seen := resolved[name]; seen && compareVersions(v, have) <= 0 {
					continue
				} else if seen {
					if ex := s.deps["nuget\x00"+name]; ex != nil {
						ex.Version, ex.versions = v, []string{v}
					}
				} else {
					s.add(Dep{Ecosystem: "nuget", Name: name, Version: v, exact: true, Dev: n.dev, Manifest: "resolved from nuget.org"})
				}
				resolved[name] = v
				next = append(next, nugetNode{name, v, n.dev})
			}
		}
		level = next
	}
	return ok
}

// parsePackagesProps reads central package versions: <PackageVersion Include="X" Version="1.2.3" />.
func (s *Scanner) parsePackagesProps(file string) {
	b, err := os.ReadFile(file)
	if err != nil {
		return
	}
	var p struct {
		Items []struct {
			Versions []struct {
				Include string `xml:"Include,attr"`
				Version string `xml:"Version,attr"`
			} `xml:"PackageVersion"`
		} `xml:"ItemGroup"`
	}
	if xmlUnmarshal(b, &p) != nil {
		return
	}
	if s.nugetCentral == nil {
		s.nugetCentral = map[string]string{}
	}
	for _, ig := range p.Items {
		for _, v := range ig.Versions {
			if lo := nugetLowest(v.Version); lo != "" {
				s.nugetCentral[normName("nuget", v.Include)] = lo
			}
		}
	}
}

// nugetMissing: packages nuget.org doesn't have (a company feed's, or unlisted and removed). They can't be checked;
// the rest of the tree still resolves.
var nugetMissing sync.Map

// Implicit framework references: versionless PackageReferences the .NET SDK resolves itself.
var nugetSDKProvided = map[string]bool{"microsoft.aspnetcore.app": true, "microsoft.aspnetcore.all": true,
	"microsoft.netcore.app": true, "microsoft.windowsdesktop.app": true, "netstandard.library": false}

// nugetFloat picks a version from the package's version list: a floating spec ("1.*", "1.2.*", "*") gets the highest
// stable match, "lowest" the lowest stable version (NuGet's rule when no version is given).
func nugetFloat(id, spec string) string {
	lid := strings.ToLower(id)
	b, err := fetchCached(nugetBase+lid+"/index.json", false)
	if err != nil {
		if strings.Contains(err.Error(), "404") {
			nugetMissing.Store(normName("nuget", id), true)
		}
		return ""
	}
	var idx struct {
		Versions []string `json:"versions"`
	}
	if json.Unmarshal(b, &idx) != nil {
		return ""
	}
	pre := strings.Contains(spec, "-")
	prefix := strings.TrimSuffix(strings.Trim(strings.Split(spec, "-")[0], "[]() "), "*")
	best := ""
	for _, v := range idx.Versions {
		if strings.Contains(v, "-") && !pre {
			continue
		}
		if spec != "lowest" && !strings.HasPrefix(v, prefix) {
			continue
		}
		if best == "" || (spec == "lowest") == (compareVersions(v, best) < 0) {
			best = v
		}
	}
	return best
}

var msbuildRef = regexp.MustCompile(`\$\(([A-Za-z_][\w.]*)\)`)

func (s *Scanner) setMSBuildProp(k, v string) {
	if k == "" || v == "" {
		return
	}
	if s.msbuildProps == nil {
		s.msbuildProps = map[string]string{}
	}
	if _, set := s.msbuildProps[k]; !set {
		s.msbuildProps[k] = v
	}
}

// msbuildInterpolate replaces $(Name) with the MSBuild properties read from the repo's project files.
func (s *Scanner) msbuildInterpolate(v string) string {
	for i := 0; i < 5 && strings.Contains(v, "$("); i++ {
		v = msbuildRef.ReplaceAllStringFunc(v, func(m string) string {
			if r, ok := s.msbuildProps[m[2:len(m)-1]]; ok {
				return r
			}
			return m
		})
	}
	return strings.TrimSpace(v)
}
