package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Dart (pub), Elixir (Hex), CocoaPods, Swift Package Manager, Conan and vcpkg. Lockfiles give the full tree; a
// manifest alone gives direct dependencies and is reported as without a lockfile.

// parseMoreManifests reads the manifests and lockfiles of these package managers in one folder.
func (s *Scanner) parseMoreManifests(dir string, names map[string]bool) {
	j := func(n string) string { return filepath.Join(dir, n) }
	switch {
	case names["pubspec.lock"]:
		s.parsePubLock(j("pubspec.lock"))
		s.noteManifest("pub", j("pubspec.yaml"), true)
	case names["pubspec.yaml"]:
		s.parseYAMLDeps(j("pubspec.yaml"), "pub", []string{"dependencies", "dev_dependencies"})
		s.noteManifest("pub", j("pubspec.yaml"), false)
	}
	switch {
	case names["mix.lock"]:
		s.parseMixLock(j("mix.lock"))
		s.noteManifest("hex", j("mix.exs"), true)
	case names["mix.exs"]:
		s.parseMixExs(j("mix.exs"))
		s.noteManifest("hex", j("mix.exs"), false)
	}
	switch {
	case names["Podfile.lock"]:
		s.parsePodfileLock(j("Podfile.lock"))
		s.noteManifest("cocoapods", j("Podfile"), true)
	case names["Podfile"]:
		s.parsePodfile(j("Podfile"))
		s.noteManifest("cocoapods", j("Podfile"), false)
	}
	switch {
	case names["Package.resolved"]:
		s.parsePackageResolved(j("Package.resolved"))
		s.noteManifest("swiftpm", j("Package.swift"), true)
	case names["Package.swift"]:
		s.parsePackageSwift(j("Package.swift"))
		s.noteManifest("swiftpm", j("Package.swift"), false)
	}
	switch {
	case names["conan.lock"]:
		s.parseConanLock(j("conan.lock"))
		s.noteManifest("conan", j("conan.lock"), true)
	case names["conanfile.txt"]:
		s.parseConanfileTxt(j("conanfile.txt"))
		s.noteManifest("conan", j("conanfile.txt"), false)
	case names["conanfile.py"]:
		s.noteManifest("conan", j("conanfile.py"), false)
	}
	if names["vcpkg.json"] {
		s.parseVcpkg(j("vcpkg.json"))
		s.noteManifest("vcpkg", j("vcpkg.json"), false) // vcpkg has no lockfile: versions follow the registry baseline
	}
}

// pubspec.lock: packages → name → {dependency, source, version}
func (s *Scanner) parsePubLock(file string) {
	b, err := os.ReadFile(file)
	if err != nil {
		return
	}
	var name, dep, source, ver, host string
	flush := func() {
		if name == "" {
			return
		}
		d := Dep{Ecosystem: "pub", Name: name, Version: ver, exact: true, Direct: strings.HasPrefix(dep, "direct"),
			Dev: dep == "direct dev", Manifest: s.rel(file)}
		switch {
		case source == "sdk":
			name = ""
			return
		case source == "git" || source == "path":
			d.Visibility, d.PrivateReason = "private", source+" dependency"
		case host != "" && !strings.Contains(host, "pub.dev") && !strings.Contains(host, "pub.dartlang.org"):
			d.Visibility, d.PrivateReason = "private", "hosted on "+host
		}
		s.add(d)
		name, dep, source, ver, host = "", "", "", "", ""
	}
	for _, l := range strings.Split(string(b), "\n") {
		t := strings.TrimSpace(l)
		indent := len(l) - len(strings.TrimLeft(l, " "))
		switch {
		case indent == 2 && strings.HasSuffix(t, ":"):
			flush()
			name = strings.Trim(strings.TrimSuffix(t, ":"), `"`)
		case indent == 4 && strings.HasPrefix(t, "dependency:"):
			dep = strings.Trim(strings.TrimSpace(strings.TrimPrefix(t, "dependency:")), `"`)
		case indent == 4 && strings.HasPrefix(t, "source:"):
			source = strings.TrimSpace(strings.TrimPrefix(t, "source:"))
		case indent == 4 && strings.HasPrefix(t, "version:"):
			ver = strings.Trim(strings.TrimSpace(strings.TrimPrefix(t, "version:")), `"`)
		case indent == 6 && strings.HasPrefix(t, "url:"):
			host = strings.Trim(strings.TrimSpace(strings.TrimPrefix(t, "url:")), `"`)
		case indent == 0 && t != "" && !strings.HasPrefix(t, "packages:"):
			flush()
		}
	}
	flush()
}

// parseYAMLDeps reads top-level dependency maps from a simple YAML manifest (pubspec.yaml): "  name: ^1.2.0".
func (s *Scanner) parseYAMLDeps(file, eco string, sections []string) {
	b, err := os.ReadFile(file)
	if err != nil {
		return
	}
	cur := ""
	for _, l := range strings.Split(string(b), "\n") {
		t := strings.TrimSpace(l)
		indent := len(l) - len(strings.TrimLeft(l, " "))
		if indent == 0 {
			cur = strings.TrimSuffix(t, ":")
			continue
		}
		if indent != 2 || t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		in := false
		for _, sec := range sections {
			in = in || cur == sec
		}
		k, v, _ := strings.Cut(t, ":")
		if !in || k == "flutter" || k == "flutter_test" || k == "sdk" {
			continue
		}
		d := Dep{Ecosystem: eco, Name: strings.TrimSpace(k), Version: strings.Trim(strings.TrimSpace(v), `"'`), Direct: true,
			Dev: cur == "dev_dependencies", Manifest: s.rel(file)}
		if d.Version == "" { // a map follows: git, path or hosted elsewhere
			d.Visibility, d.PrivateReason = "private", "git, path or other source"
		}
		s.add(d)
	}
}

var mixGitLine = regexp.MustCompile(`^\s*"([^"]+)":\s*\{:git,`)
var mixLockLine = regexp.MustCompile(`^\s*"([^"]+)":\s*\{:(hex),\s*:?"?([\w.-]+)"?,\s*"([^"]+)"`)

// mix.lock: "name": {:hex, :name, "1.2.3", ...} or {:git, "url", "sha", ...}
func (s *Scanner) parseMixLock(file string) {
	b, err := os.ReadFile(file)
	if err != nil {
		return
	}
	for _, l := range strings.Split(string(b), "\n") {
		if g := mixGitLine.FindStringSubmatch(l); g != nil {
			s.add(Dep{Ecosystem: "hex", Name: g[1], Visibility: "private", PrivateReason: "git dependency", Manifest: s.rel(file)})
			continue
		}
		m := mixLockLine.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		d := Dep{Ecosystem: "hex", Name: m[1], Manifest: s.rel(file)}
		if m[2] == "hex" {
			d.Version, d.exact = m[4], true
		} else {
			d.Visibility, d.PrivateReason = "private", "git dependency"
		}
		s.add(d)
	}
}

var mixExsDep = regexp.MustCompile(`\{\s*:(\w+)\s*,\s*"([^"]+)"`)

func (s *Scanner) parseMixExs(file string) {
	b, err := os.ReadFile(file)
	if err != nil {
		return
	}
	for _, m := range mixExsDep.FindAllStringSubmatch(string(b), -1) {
		s.add(Dep{Ecosystem: "hex", Name: m[1], Version: m[2], Direct: true, Manifest: s.rel(file)})
	}
}

var podLine = regexp.MustCompile(`^  - "?([^\s"(]+)"? \(([^)]+)\)`)

// Podfile.lock: PODS lists every pod (subspecs as Name/Sub); EXTERNAL SOURCES names the ones from git or a path.
func (s *Scanner) parsePodfileLock(file string) {
	b, err := os.ReadFile(file)
	if err != nil {
		return
	}
	section, external := "", map[string]bool{}
	pods := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if l != "" && l[0] != ' ' {
			section = strings.TrimSuffix(strings.TrimSpace(l), ":")
			continue
		}
		switch section {
		case "PODS":
			if m := podLine.FindStringSubmatch(l); m != nil {
				pods[strings.Split(m[1], "/")[0]] = strings.TrimPrefix(m[2], "= ")
			}
		case "EXTERNAL SOURCES", "CHECKOUT OPTIONS":
			if t := strings.TrimSpace(l); strings.HasSuffix(t, ":") && strings.HasPrefix(l, "  ") && !strings.HasPrefix(l, "    ") {
				external[strings.Split(strings.Trim(strings.TrimSuffix(t, ":"), `"`), "/")[0]] = true
			}
		}
	}
	for name, v := range pods {
		d := Dep{Ecosystem: "cocoapods", Name: name, Version: v, exact: true, Manifest: s.rel(file)}
		if external[name] {
			d.Visibility, d.PrivateReason = "private", "git or path source"
		}
		s.add(d)
	}
}

// Package.resolved (format 1: object.pins with repositoryURL; 2 and 3: pins with location). Packages are named by
// their repository, e.g. github.com/apple/swift-crypto.
func (s *Scanner) parsePackageResolved(file string) {
	b, err := os.ReadFile(file)
	if err != nil {
		return
	}
	type pin struct {
		Location string `json:"location"`
		RepoURL  string `json:"repositoryURL"`
		State    struct {
			Version string `json:"version"`
		} `json:"state"`
	}
	var f struct {
		Pins   []pin `json:"pins"`
		Object struct {
			Pins []pin `json:"pins"`
		} `json:"object"`
	}
	if json.Unmarshal(b, &f) != nil {
		return
	}
	for _, p := range append(f.Pins, f.Object.Pins...) {
		loc := p.Location
		if loc == "" {
			loc = p.RepoURL
		}
		name := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(loc, "https://"), "http://"), "git@"), ".git")
		name = strings.Replace(name, ":", "/", 1)
		d := Dep{Ecosystem: "swiftpm", Name: name, Version: p.State.Version, exact: p.State.Version != "", Manifest: s.rel(file)}
		if !strings.HasPrefix(name, "github.com/") && !strings.HasPrefix(name, "gitlab.com/") {
			d.Visibility, d.PrivateReason = "private", "repository "+strings.Split(name, "/")[0]
		}
		s.add(d)
	}
}

var conanRef = regexp.MustCompile(`^([a-z0-9_.+-]+)/([^@#%\s]+)`)

func (s *Scanner) parseConanLock(file string) {
	b, err := os.ReadFile(file)
	if err != nil {
		return
	}
	var f struct {
		Requires      []string `json:"requires"`
		BuildRequires []string `json:"build_requires"`
	}
	if json.Unmarshal(b, &f) != nil {
		return
	}
	for i, list := range [][]string{f.Requires, f.BuildRequires} {
		for _, r := range list {
			if m := conanRef.FindStringSubmatch(r); m != nil {
				s.add(Dep{Ecosystem: "conan", Name: m[1], Version: m[2], exact: true, Dev: i == 1, Manifest: s.rel(file)})
			}
		}
	}
}

func (s *Scanner) parseConanfileTxt(file string) {
	b, err := os.ReadFile(file)
	if err != nil {
		return
	}
	section := ""
	for _, l := range strings.Split(string(b), "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "[") {
			section = t
			continue
		}
		if m := conanRef.FindStringSubmatch(t); m != nil && (section == "[requires]" || section == "[tool_requires]" || section == "[build_requires]") {
			s.add(Dep{Ecosystem: "conan", Name: m[1], Version: m[2], exact: !strings.ContainsAny(m[2], "[]"), Direct: true,
				Dev: section != "[requires]", Manifest: s.rel(file)})
		}
	}
}

func (s *Scanner) parseVcpkg(file string) {
	b, err := os.ReadFile(file)
	if err != nil {
		return
	}
	var f struct {
		Dependencies []json.RawMessage `json:"dependencies"`
		Overrides    []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"overrides"`
	}
	if json.Unmarshal(b, &f) != nil {
		return
	}
	pinned := map[string]string{}
	for _, o := range f.Overrides {
		pinned[o.Name] = o.Version
	}
	for _, raw := range f.Dependencies {
		var name string
		if json.Unmarshal(raw, &name) != nil {
			var o struct {
				Name string `json:"name"`
			}
			json.Unmarshal(raw, &o)
			name = o.Name
		}
		if name != "" {
			s.add(Dep{Ecosystem: "vcpkg", Name: name, Version: pinned[name], exact: pinned[name] != "", Direct: true, Manifest: s.rel(file)})
		}
	}
}
