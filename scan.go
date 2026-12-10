package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Dep is one dependency as discovered from manifests, before classification.
type Dep struct {
	Ecosystem     string
	Name          string
	Version       string
	exact         bool     // version came from a lockfile / exact pin
	versions      []string // every exact version seen (a monorepo can hold several); the worst one decides the status
	Direct        bool
	Visibility    string // public | private
	PrivateReason string
	Manifest      string // relative to the scan root
	SourceDir     string // absolute; "" when no local source is known
	Dev           bool   // only ever seen as a development dependency
}

// Scanner holds one scan's state.
type Scanner struct {
	Root            string
	Catalog         *Catalog
	PrivatePatterns []string
	As              string // "eco:name[@version]": treat the scan root as this package (published-package scans)
	NoSource        bool
	Resolve         bool              // --resolve: fill in trees without a lockfile from the public registries
	ResolveKnown    bool              // the default: the same, but only from direct dependencies the catalogue knows
	mvnManaged      map[string]string // the repo's own Maven dependencyManagement: overrides versions everywhere
	mvnBoms         [][3]string       // BOMs and parent POMs the repo imports from a registry: they supply versions it leaves out
	mvnProps        map[string]string // properties set in the repo's POMs and Gradle builds (first one wins)
	gradleGroups    map[string]bool   // group = '…' of the repo's own Gradle projects
	unreadDirects   map[string]int    // per ecosystem: declarations the parser couldn't read (a tree can't be complete)
	goImports       map[string]bool   // import paths used by non-test Go code (nil: no go.mod)
	pkgInfo         string            // PKG-INFO / METADATA of a published PyPI package, when read
	nugetCentral    map[string]string // Directory.Packages.props: central NuGet versions
	msbuildProps    map[string]string // MSBuild properties from project files and Directory.Build.props (first wins)
	Warn            func(string)

	deps       map[string]*Dep
	coverage   Coverage
	order      []string
	selfKey    string
	self       *Dep
	rootNames  map[string]bool // keys of manifests at the repo root: they are the repo itself, not deps
	lockGraphs []lockGraph     // yarn / pnpm / bun / uv lockfiles, added after the manifests (see finishLockGraphs)
	runtimes   []runtimeHit    // runtime versions found (Dockerfiles, .nvmrc, engines, …): see runtimes.go
	goModules  []goModuleInfo  // every go.mod and go.work read (gotls.go)
	goTLS      goTLSState      // Go TLS settings and main packages (gotls.go)
	pins       []runtimePin    // TLS group and curve lists for Node, the JDK and OpenSSL (runtime_pins.go)
	pinsUnread []string        // files a pin could sit in that could not be read
}

// Directories never searched for manifests (dependency trees and build output).
var skipDirs = map[string]bool{
	"node_modules": true, "vendor": true, ".git": true, ".venv": true, "venv": true,
	"target": true, "dist": true, "build": true, "__pycache__": true, ".hg": true, ".svn": true,
	// Test fixtures hold sample manifests, not this repo's dependencies.
	"testdata": true, "fixtures": true, "__fixtures__": true, "fixture_repos": true,
}

func NewScanner(root string, cat *Catalog) *Scanner {
	return &Scanner{Root: root, Catalog: cat, Warn: func(string) {}, deps: map[string]*Dep{}, rootNames: map[string]bool{}, unreadDirects: map[string]int{}}
}

func (s *Scanner) rel(p string) string {
	r, err := filepath.Rel(s.Root, p)
	if err != nil {
		return p
	}
	return filepath.ToSlash(r)
}

// add merges a dependency into the scan, keyed by ecosystem + normalised name.
func (s *Scanner) add(d Dep) *Dep {
	d.Name = normName(d.Ecosystem, d.Name)
	key := d.Ecosystem + "\x00" + d.Name
	if key == s.selfKey || s.rootNames[key] {
		return nil
	}
	if d.Visibility == "" {
		d.Visibility = "public"
	}
	ex, ok := s.deps[key]
	if !ok {
		nd := d
		nd.addVersion(d)
		s.deps[key] = &nd
		s.order = append(s.order, key)
		return &nd
	}
	if d.Direct {
		ex.Direct = true
	}
	ex.Dev = ex.Dev && d.Dev // a package used outside development anywhere is not dev-only
	if (d.exact && !ex.exact) || (ex.Version == "" && d.Version != "") {
		ex.Version, ex.exact, ex.Manifest = d.Version, d.exact, d.Manifest
	}
	ex.addVersion(d)
	if d.Visibility == "private" && ex.Visibility != "private" {
		ex.Visibility, ex.PrivateReason = "private", d.PrivateReason
	}
	if ex.SourceDir == "" {
		ex.SourceDir = d.SourceDir
	}
	return ex
}

func (d *Dep) addVersion(from Dep) {
	if !from.exact || from.Version == "" {
		return
	}
	for _, v := range d.versions {
		if v == from.Version {
			return
		}
	}
	d.versions = append(d.versions, from.Version)
}

// allVersions is every exact version seen, oldest first; else the one declared version (a range), if any.
func (d *Dep) allVersions() []string {
	if len(d.versions) > 0 {
		vs := append([]string(nil), d.versions...)
		sort.Slice(vs, func(i, j int) bool { return compareVersions(vs[i], vs[j]) < 0 })
		return vs
	}
	if d.Version != "" {
		return []string{d.Version}
	}
	return nil
}

func (s *Scanner) markPrivate(d *Dep, reason string) {
	if d != nil && d.Visibility != "private" {
		d.Visibility, d.PrivateReason = "private", reason
	}
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func isDir(p string) bool { st, err := os.Stat(p); return err == nil && st.IsDir() }

func fileExists(p string) bool { st, err := os.Stat(p); return err == nil && !st.IsDir() }

// Run discovers manifests, classifies every dependency and returns the report.
func (s *Scanner) Run() *Report {
	s.detectSelf()

	manifests := map[string][]string{} // dir → base names
	var dirs []string
	filepath.WalkDir(s.Root, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if e.IsDir() {
			if p != s.Root && skipDirs[e.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if kind, ok := unsupportedLockfiles[e.Name()]; ok {
			s.coverage.Unsupported = append(s.coverage.Unsupported, UnsupportedFile{File: s.rel(p), Kind: kind})
		}
		dir := filepath.Dir(p)
		if _, ok := manifests[dir]; !ok {
			dirs = append(dirs, dir)
		}
		manifests[dir] = append(manifests[dir], e.Name())
		return nil
	})
	sort.Strings(dirs)

	for _, dir := range dirs {
		names := map[string]bool{}
		for _, n := range manifests[dir] {
			names[n] = true
		}
		if names["package.json"] {
			s.parseNpm(dir, names["package-lock.json"])
			s.noteManifest("npm", filepath.Join(dir, "package.json"), s.npmLocked(dir))
		}
		if names["yarn.lock"] {
			s.parseYarnLock(filepath.Join(dir, "yarn.lock"))
		}
		if names["pnpm-lock.yaml"] {
			s.parsePnpmLock(filepath.Join(dir, "pnpm-lock.yaml"))
		}
		if names["bun.lock"] {
			s.parseBunLock(filepath.Join(dir, "bun.lock"))
		}
		if names["uv.lock"] {
			s.parseUvLock(filepath.Join(dir, "uv.lock"))
		}
		if names["Pipfile.lock"] {
			s.parsePipfileLock(filepath.Join(dir, "Pipfile.lock"))
			s.noteManifest("pypi", filepath.Join(dir, "Pipfile.lock"), true)
		}
		if names["packages.lock.json"] {
			s.parseNugetLock(filepath.Join(dir, "packages.lock.json"))
		}
		for _, n := range []string{"Directory.Build.props", "Directory.Build.targets", "Packages.props"} {
			if names[n] {
				s.parseCsproj(filepath.Join(dir, n))
				s.parsePackagesProps(filepath.Join(dir, n))
			}
		}
		if names["Directory.Packages.props"] {
			s.parsePackagesProps(filepath.Join(dir, "Directory.Packages.props"))
		}
		for _, n := range []string{"build.gradle", "build.gradle.kts"} {
			if names[n] {
				if names["gradle.properties"] {
					s.parseGradleProperties(filepath.Join(dir, "gradle.properties"))
				}
				s.parseGradleBuild(filepath.Join(dir, n))
				s.noteManifest("maven", filepath.Join(dir, n), s.lockAbove(dir, "gradle.lockfile"))
			}
		}
		if names["gradle.lockfile"] {
			s.parseGradleLockfile(filepath.Join(dir, "gradle.lockfile"))
		}
		if filepath.Base(dir) == "dependency-locks" {
			for n := range names {
				if strings.HasSuffix(n, ".lockfile") {
					s.parseGradleLockfile(filepath.Join(dir, n))
				}
			}
		}
		if filepath.Base(dir) == "gradle" && names["libs.versions.toml"] {
			s.parseGradleCatalog(filepath.Join(dir, "libs.versions.toml"))
		}
		for n := range names {
			if strings.HasPrefix(n, "requirements") && strings.HasSuffix(n, ".txt") {
				s.noteManifest("pypi", filepath.Join(dir, n), s.parseRequirements(filepath.Join(dir, n)))
			}
			if strings.HasSuffix(n, ".csproj") {
				s.parseCsproj(filepath.Join(dir, n))
				s.noteManifest("nuget", filepath.Join(dir, n), names["packages.lock.json"])
			}
		}
		if names["pyproject.toml"] {
			s.parsePyproject(dir)
			s.noteManifest("pypi", filepath.Join(dir, "pyproject.toml"), names["poetry.lock"] || s.lockAbove(dir, "uv.lock"))
		}
		if names["PKG-INFO"] && s.As != "" && dir == s.Root {
			s.parsePkgInfo(dir, "PKG-INFO")
		}
		if names["METADATA"] && s.As != "" && strings.HasSuffix(dir, ".dist-info") && filepath.Dir(dir) == s.Root {
			s.parsePkgInfo(dir, "METADATA") // a wheel: the same headers, in <name>.dist-info/METADATA
		}
		if names["poetry.lock"] {
			s.parsePoetryLock(dir)
		}
		if names["go.work"] {
			if gw, err := readGoMod(filepath.Join(dir, "go.work")); err == nil {
				s.goModules = append(s.goModules, goModuleInfo{dir: dir, rel: s.rel(filepath.Join(dir, "go.work")), gm: gw})
			}
		}
		if names["go.mod"] {
			if s.goImports == nil {
				s.collectGoImports()
			}
			s.parseGoMod(dir)
			s.noteManifest("go", filepath.Join(dir, "go.mod"), true) // go.mod lists indirect requirements itself
		}
		if names["Cargo.toml"] {
			s.parseCargo(dir, names["Cargo.lock"])
			s.noteManifest("cargo", filepath.Join(dir, "Cargo.toml"), names["Cargo.lock"] || s.cargoLockAbove(dir))
		}
		if names["pom.xml"] {
			s.parsePom(dir)
			s.noteManifest("maven", filepath.Join(dir, "pom.xml"), false) // the full tree needs Maven's resolver
		}
		if names["Gemfile.lock"] {
			s.parseGemfileLock(dir)
			s.noteManifest("rubygems", filepath.Join(dir, "Gemfile.lock"), true)
		}
		if names["composer.json"] {
			s.parseComposer(dir, names["composer.lock"])
			s.noteManifest("packagist", filepath.Join(dir, "composer.json"), names["composer.lock"])
		}
		s.parseMoreManifests(dir, names)
		s.parseRuntimeFiles(dir, names)
		for n := range names {
			if isDockerfile(n) {
				s.parseDockerfile(filepath.Join(dir, n))
			}
		}
		for n := range names {
			if strings.EqualFold(n, "nuget.config") {
				s.noteNugetConfig(filepath.Join(dir, n))
			}
		}
	}

	if s.goImports != nil { // a Go repo: GODEBUG set for its programs outside Go code
		for _, dir := range dirs {
			for _, n := range manifests[dir] {
				p := filepath.Join(dir, n)
				if rel := s.rel(p); goEnvFile(n) && !nonProductPath(rel) && !hiddenPath(rel) {
					s.goTLSEnvFile(p)
				}
			}
		}
		s.finishGoTLS()
	}
	s.finishLockGraphs()

	// --private patterns win over everything else.
	for _, k := range s.order {
		d := s.deps[k]
		if p, ok := matchAny(s.PrivatePatterns, d.Name); ok {
			s.markPrivate(d, "matches --private "+p)
		}
	}
	s.markDevOnly()
	if s.Resolve || s.ResolveKnown {
		s.resolveUnlocked() // after the private marking: private names never leave the machine
	}
	return s.classify()
}

// detectSelf names the repository's own package from the root manifests (first found wins).
func (s *Scanner) detectSelf() {
	root := s.Root
	type cand struct{ eco, name, version string }
	var cands []cand
	if pj, err := readPackageJSON(filepath.Join(root, "package.json")); err == nil && pj.Name != "" {
		cands = append(cands, cand{"npm", pj.Name, pj.Version})
	}
	if gm, err := readGoMod(filepath.Join(root, "go.mod")); err == nil && gm.Module != "" {
		cands = append(cands, cand{"go", gm.Module, ""})
	}
	if name, ver := pyprojectName(filepath.Join(root, "pyproject.toml")); name != "" {
		cands = append(cands, cand{"pypi", name, ver})
	}
	if name, ver := cargoPackageName(filepath.Join(root, "Cargo.toml")); name != "" {
		cands = append(cands, cand{"cargo", name, ver})
	}
	if ga, ver := pomCoordinates(filepath.Join(root, "pom.xml")); ga != "" {
		cands = append(cands, cand{"maven", ga, ver})
	}
	if name, ver := composerName(filepath.Join(root, "composer.json")); name != "" {
		cands = append(cands, cand{"packagist", name, ver})
	}
	for _, c := range cands {
		s.rootNames[c.eco+"\x00"+normName(c.eco, c.name)] = true
	}
	if s.As != "" {
		if eco, rest, ok := strings.Cut(s.As, ":"); ok && rest != "" {
			name, ver, _ := strings.Cut(rest, "@")
			if strings.HasPrefix(rest, "@") { // npm scope: @scope/name@1.2.3
				name, ver, _ = strings.Cut(rest[1:], "@")
				name = "@" + name
			}
			cands = append([]cand{{eco, name, ver}}, cands...)
			s.rootNames[eco+"\x00"+normName(eco, name)] = true
		}
	}
	if len(cands) == 0 {
		if s.As == "" { // no root manifest (C/C++, scripts, requirements-only): still scan the repo's own code
			s.self = &Dep{Ecosystem: "repo", Name: filepath.Base(s.Root), Direct: true, Visibility: "private",
				PrivateReason: "this repository", Manifest: ".", SourceDir: s.Root}
		}
		return
	}
	c := cands[0]
	s.self = &Dep{Ecosystem: c.eco, Name: normName(c.eco, c.name), Version: c.version, Direct: true,
		Visibility: "private", PrivateReason: "this repository", Manifest: ".", SourceDir: root}
	s.selfKey = c.eco + "\x00" + s.self.Name
}

// Lockfile formats the scanner does not read yet. Their presence lowers inventory confidence:
// the ecosystem's transitive dependencies are missing from the report.
var unsupportedLockfiles = map[string]string{
	"bun.lockb": "npm (bun binary lockfile)",
}

// Coverage is the inventory-confidence part of the report: which manifests had a lockfile the scanner
// read (so transitive dependencies are included) and which lockfile formats were present but not read.
type Coverage struct {
	Ecosystems  map[string]*EcoCoverage `json:"ecosystems"`
	Unsupported []UnsupportedFile       `json:"unsupported"`
	Source      SourceCoverage          `json:"source"` // the repo's own code and private packages that were read
}

// SourceCoverage counts code files read and not read across every local code scan in the report.
type SourceCoverage struct {
	FilesRead int            `json:"files_read"`
	Skipped   map[string]int `json:"skipped"` // reason → files (over_size, over_count, unreadable)
	// Read besides code: configuration, key and certificate files.
	ConfigRead int `json:"config_read,omitempty"`
	// Code files in folders skipped on purpose (fixtures, build_output, hidden). They don't block NO PKC: fixtures
	// and build output don't ship as written; hidden folders are listed so a reader can judge.
	SkippedFolders map[string]int `json:"skipped_folders,omitempty"`
	// Code files in languages the scanner has no patterns for (by extension). Unlike folders skipped by design,
	// these block NO PKC: they are the repo's own code, unread.
	UnreadLanguage map[string]int `json:"unread_language,omitempty"`
}

func (c SourceCoverage) SkippedTotal() int {
	n := 0
	for _, v := range c.Skipped {
		n += v
	}
	return n
}

type EcoCoverage struct {
	Manifests   int      `json:"manifests"`
	Locked      int      `json:"locked"`
	Resolved    int      `json:"resolved,omitempty"`      // manifests without a lockfile whose tree --resolve filled in
	NotLookedUp int      `json:"not_looked_up,omitempty"` // direct dependencies not sent to a registry: not in the catalogue
	Unlocked    []string `json:"unlocked"`                // up to 10 manifests read without a lockfile
	Direct      int      `json:"direct"`
	Transitive  int      `json:"transitive"`
	DevOnly     int      `json:"dev_only"`
	Unknown     int      `json:"unknown"`
}

type UnsupportedFile struct {
	File string `json:"file"`
	Kind string `json:"kind"`
}

func (s *Scanner) noteManifest(eco, file string, locked bool) {
	if s.coverage.Ecosystems == nil {
		s.coverage.Ecosystems = map[string]*EcoCoverage{}
	}
	c := s.coverage.Ecosystems[eco]
	if c == nil {
		c = &EcoCoverage{Unlocked: []string{}}
		s.coverage.Ecosystems[eco] = c
	}
	c.Manifests++
	if locked {
		c.Locked++
	} else if len(c.Unlocked) < 10 {
		c.Unlocked = append(c.Unlocked, s.rel(file))
	}
}

// cargoLockAbove reports a workspace Cargo.lock in a parent directory (members share the root lock).
func (s *Scanner) cargoLockAbove(dir string) bool {
	for d := filepath.Dir(dir); strings.HasPrefix(d, s.Root); d = filepath.Dir(d) {
		if fileExists(filepath.Join(d, "Cargo.lock")) {
			return true
		}
		if d == s.Root {
			break
		}
	}
	return false
}
