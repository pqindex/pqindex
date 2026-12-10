package main

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Lockfiles beyond package-lock / poetry / Cargo / Gemfile / composer: yarn (classic and berry), pnpm (v5-v9),
// bun.lock, uv.lock, Pipfile.lock, NuGet packages.lock.json, gradle.lockfile, plus Gradle's direct
// declarations (build.gradle[.kts], gradle/libs.versions.toml).
//
// Lockfiles that carry a dependency graph (yarn, pnpm, bun, uv) are collected first and added after every
// manifest is read: a package is dev-only when no production root reaches it, the roots being the
// production direct dependencies the manifests declared (or, for uv, the workspace members' requirements).

type lockPkg struct {
	name, version string
	private       string // reason, when the package does not come from the public registry
	deps          []string
	dev           int // -1 unknown, 0 prod, 1 dev (formats that say so directly)
}

type lockGraph struct {
	eco, file string
	pkgs      []lockPkg
	roots     []string // production roots named by the lockfile itself; nil: use the manifests' direct deps
}

func (s *Scanner) addLockGraph(g lockGraph) {
	if len(g.pkgs) > 0 {
		s.lockGraphs = append(s.lockGraphs, g)
	}
}

// finishLockGraphs adds every collected lockfile package, marking dev-only ones by reachability.
func (s *Scanner) finishLockGraphs() {
	for _, g := range s.lockGraphs {
		adj := map[string][]string{}
		for _, p := range g.pkgs {
			k := normName(g.eco, p.name)
			for _, d := range p.deps {
				adj[k] = append(adj[k], normName(g.eco, d))
			}
		}
		roots := g.roots
		if roots == nil {
			for _, k := range s.order {
				if d := s.deps[k]; d.Ecosystem == g.eco && d.Direct && !d.Dev {
					roots = append(roots, d.Name)
				}
			}
		}
		hasGraph := len(adj) > 0
		reach := map[string]bool{}
		queue := []string{}
		for _, r := range roots {
			r = normName(g.eco, r)
			if !reach[r] {
				reach[r] = true
				queue = append(queue, r)
			}
		}
		for len(queue) > 0 {
			k := queue[0]
			queue = queue[1:]
			for _, n := range adj[k] {
				if !reach[n] {
					reach[n] = true
					queue = append(queue, n)
				}
			}
		}
		for _, p := range g.pkgs {
			if p.name == "" {
				continue
			}
			dev := false
			switch {
			case p.dev >= 0:
				dev = p.dev == 1
			case hasGraph && len(roots) > 0:
				dev = !reach[normName(g.eco, p.name)]
			}
			d := Dep{Ecosystem: g.eco, Name: p.name, Version: p.version, exact: p.version != "", Manifest: g.file, Dev: dev}
			if p.private != "" {
				d.Visibility, d.PrivateReason = "private", p.private
			}
			s.add(d)
		}
	}
}

// lockAbove reports whether one of names exists in dir or a parent up to the scan root (workspace roots
// keep one lockfile for every member).
func (s *Scanner) lockAbove(dir string, names ...string) bool {
	for d := dir; strings.HasPrefix(d, s.Root); d = filepath.Dir(d) {
		for _, n := range names {
			if fileExists(filepath.Join(d, n)) {
				return true
			}
		}
		if d == s.Root {
			break
		}
	}
	return false
}

var npmLockNames = []string{"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"}

// npmLocked: a lockfile beside the package.json, or above it in a workspace root (a package.json with
// "workspaces", or pnpm-workspace.yaml). A lockfile above an unrelated nested project does not cover it.
func (s *Scanner) npmLocked(dir string) bool {
	for d := dir; strings.HasPrefix(d, s.Root); d = filepath.Dir(d) {
		has := false
		for _, n := range npmLockNames {
			has = has || fileExists(filepath.Join(d, n))
		}
		if has && (d == dir || fileExists(filepath.Join(d, "pnpm-workspace.yaml")) || hasWorkspaces(filepath.Join(d, "package.json"))) {
			return true
		}
		if d == s.Root {
			break
		}
	}
	return false
}

func hasWorkspaces(pkgJSON string) bool {
	b, err := os.ReadFile(pkgJSON)
	if err != nil {
		return false
	}
	var pj struct {
		Workspaces json.RawMessage `json:"workspaces"`
	}
	return json.Unmarshal(b, &pj) == nil && len(pj.Workspaces) > 0 && string(pj.Workspaces) != "null"
}

// npmSpecName splits "name@spec" (scoped names start with @).
func npmSpecName(spec string) (name, rest string) {
	spec = unquote(spec)
	start := 0
	if strings.HasPrefix(spec, "@") {
		start = 1
	}
	i := strings.Index(spec[start:], "@")
	if i < 0 {
		return spec, ""
	}
	i += start
	return spec[:i], spec[i+1:]
}

// npmResolvedPrivacy: a reason when a lockfile's resolution is not the public registry.
func npmResolvedPrivacy(name, res string) string {
	switch {
	case res == "":
		return ""
	case strings.Contains(res, "workspace:") || strings.Contains(res, "link:") || strings.Contains(res, "portal:"):
		return "local workspace package"
	case strings.HasPrefix(res, "file:") || strings.Contains(res, "@file:"):
		return "local path " + res
	case strings.HasPrefix(res, "git") || strings.Contains(res, "github:") || strings.Contains(res, ".git#"):
		return "git dependency " + originOf(res)
	case strings.HasPrefix(res, "http"):
		if h := hostOf(res); !isPublicNpmHost(h) && strings.HasPrefix(name, "@") {
			return "resolved from " + originOf(res)
		}
	}
	return ""
}

func unquote(s string) string { return strings.Trim(strings.TrimSpace(s), `"'`) }

// parseYarnLock reads classic (v1) and berry (v2+) yarn.lock.
func (s *Scanner) parseYarnLock(file string) {
	f, err := os.Open(file)
	if err != nil {
		return
	}
	defer f.Close()
	g := lockGraph{eco: "npm", file: s.rel(file)}
	var cur *lockPkg
	inDeps := false
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 4*1024*1024)
	flush := func() {
		if cur != nil && cur.name != "" {
			g.pkgs = append(g.pkgs, *cur)
		}
		cur = nil
	}
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		t := strings.TrimSpace(line)
		switch {
		case indent == 0:
			flush()
			inDeps = false
			key := strings.TrimSuffix(t, ":")
			if key == "__metadata" {
				continue
			}
			first := strings.Split(key, ",")[0]
			name, _ := npmSpecName(first)
			cur = &lockPkg{name: name, dev: -1}
		case cur == nil:
		case indent == 2:
			inDeps = t == "dependencies:" || t == "optionalDependencies:"
			if v, ok := strings.CutPrefix(t, "version "); ok {
				cur.version = unquote(v)
			} else if v, ok := strings.CutPrefix(t, "version:"); ok {
				cur.version = unquote(v)
			} else if v, ok := strings.CutPrefix(t, "resolved "); ok {
				cur.private = npmResolvedPrivacy(cur.name, unquote(v))
			} else if v, ok := strings.CutPrefix(t, "resolution:"); ok {
				_, res := npmSpecName(unquote(v))
				if !strings.HasPrefix(res, "npm:") && !strings.HasPrefix(res, "patch:") {
					cur.private = npmResolvedPrivacy(cur.name, res)
				}
			}
		case indent >= 4 && inDeps:
			dep := t
			if i := strings.IndexAny(t, " :"); i > 0 && !strings.HasPrefix(t, `"`) {
				dep = t[:i]
			} else if strings.HasPrefix(t, `"`) {
				if j := strings.Index(t[1:], `"`); j >= 0 {
					dep = t[1 : j+1]
				}
			}
			cur.deps = append(cur.deps, unquote(dep))
		}
	}
	flush()
	s.addLockGraph(g)
}

var pnpmPeerSuffix = regexp.MustCompile(`\(.*$`)

// parsePnpmLock reads pnpm-lock.yaml v5 (/name/1.0.0), v6 (/name@1.0.0) and v9 (name@1.0.0 + snapshots).
func (s *Scanner) parsePnpmLock(file string) {
	f, err := os.Open(file)
	if err != nil {
		return
	}
	defer f.Close()
	byKey := map[string]*lockPkg{}
	var order []string
	section := ""
	var cur *lockPkg
	sub := ""
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		t := strings.TrimSpace(line)
		if indent == 0 {
			section = strings.TrimSuffix(t, ":")
			cur = nil
			continue
		}
		if section != "packages" && section != "snapshots" {
			continue
		}
		switch {
		case indent == 2 && strings.HasSuffix(t, ":"):
			key := strings.TrimPrefix(unquote(strings.TrimSuffix(t, ":")), "/")
			key = pnpmPeerSuffix.ReplaceAllString(key, "")
			var name, ver string
			if i := strings.LastIndex(key, "@"); i > 0 {
				name, ver = key[:i], key[i+1:]
			} else if i := strings.LastIndex(key, "/"); i > 0 { // v5
				name, ver = key[:i], strings.SplitN(key[i+1:], "_", 2)[0]
			} else {
				name = key
			}
			k := name + "@" + ver
			if byKey[k] == nil {
				byKey[k] = &lockPkg{name: name, version: ver, dev: -1}
				order = append(order, k)
			}
			cur, sub = byKey[k], ""
		case cur == nil:
		case indent == 4:
			sub = strings.TrimSuffix(t, ":")
			if v, ok := strings.CutPrefix(t, "dev:"); ok {
				if strings.TrimSpace(v) == "true" {
					cur.dev = 1
				} else {
					cur.dev = 0
				}
			}
			if v, ok := strings.CutPrefix(t, "resolution:"); ok {
				switch {
				case strings.Contains(v, "directory:") || strings.Contains(v, "tarball: file:"):
					cur.private = "local path"
				case strings.Contains(v, "repo:") || strings.Contains(v, "commit:"):
					cur.private = "git dependency"
				}
			}
			if strings.HasPrefix(cur.version, "file:") || strings.HasPrefix(cur.version, "link:") {
				cur.private = "local workspace package"
			}
		case indent == 6 && (sub == "dependencies" || sub == "optionalDependencies"):
			if i := strings.Index(t, ":"); i > 0 {
				cur.deps = append(cur.deps, unquote(t[:i]))
			}
		}
	}
	g := lockGraph{eco: "npm", file: s.rel(file)}
	for _, k := range order {
		g.pkgs = append(g.pkgs, *byKey[k])
	}
	s.addLockGraph(g)
}

var trailingComma = regexp.MustCompile(`,(\s*[}\]])`)

// parseBunLock reads the text bun.lock (JSON with trailing commas). bun.lockb is binary and stays unread.
func (s *Scanner) parseBunLock(file string) {
	b, err := os.ReadFile(file)
	if err != nil {
		return
	}
	var lock struct {
		Packages map[string][]json.RawMessage `json:"packages"`
	}
	if err := json.Unmarshal(trailingComma.ReplaceAll(b, []byte("$1")), &lock); err != nil {
		s.Warn("could not read " + s.rel(file) + ": " + err.Error())
		return
	}
	g := lockGraph{eco: "npm", file: s.rel(file)}
	for _, entry := range lock.Packages {
		if len(entry) == 0 {
			continue
		}
		var id string
		if json.Unmarshal(entry[0], &id) != nil {
			continue
		}
		name, ver := npmSpecName(id)
		p := lockPkg{name: name, version: ver, dev: -1}
		if strings.Contains(ver, ":") && !strings.HasPrefix(ver, "npm:") {
			p.private, p.version = npmResolvedPrivacy(name, ver), ""
		}
		for _, raw := range entry[1:] {
			var meta struct {
				Deps map[string]string `json:"dependencies"`
				Opt  map[string]string `json:"optionalDependencies"`
			}
			if json.Unmarshal(raw, &meta) == nil {
				for d := range meta.Deps {
					p.deps = append(p.deps, d)
				}
				for d := range meta.Opt {
					p.deps = append(p.deps, d)
				}
			}
		}
		g.pkgs = append(g.pkgs, p)
	}
	s.addLockGraph(g)
}

var tomlNameField = regexp.MustCompile(`name\s*=\s*"([^"]+)"`)

// parseUvLock reads uv.lock: [[package]] tables; workspace members (editable / virtual sources) are the roots.
func (s *Scanner) parseUvLock(file string) {
	tables, err := readTOML(file)
	if err != nil {
		return
	}
	g := lockGraph{eco: "pypi", file: s.rel(file), roots: []string{}}
	var cur *lockPkg
	member := false
	flush := func() {
		if cur != nil {
			g.pkgs = append(g.pkgs, *cur)
		}
		cur = nil
	}
	for _, t := range tables {
		switch t.Name {
		case "package":
			flush()
			cur = &lockPkg{name: tomlString(t.KV["name"]), version: tomlString(t.KV["version"]), dev: -1}
			src := tomlInline(t.KV["source"])
			member = src["editable"] != "" || src["virtual"] != ""
			switch {
			case member:
				cur.private = "local workspace package"
			case src["path"] != "" || src["directory"] != "":
				cur.private = "local path " + src["path"] + src["directory"]
			case src["git"] != "":
				cur.private = "git dependency " + originOf(src["git"])
			case src["registry"] != "" && !isPublicPypiURL(src["registry"]):
				cur.private = "index " + originOf(src["registry"])
			}
			for _, m := range tomlNameField.FindAllStringSubmatch(t.KV["dependencies"], -1) {
				cur.deps = append(cur.deps, m[1])
				if member {
					g.roots = append(g.roots, m[1])
				}
			}
		case "package.optional-dependencies": // extras the project chose to offer: count as production
			if cur == nil {
				continue
			}
			for _, k := range t.Keys {
				for _, m := range tomlNameField.FindAllStringSubmatch(t.KV[k], -1) {
					cur.deps = append(cur.deps, m[1])
					if member {
						g.roots = append(g.roots, m[1])
					}
				}
			}
		}
	}
	flush()
	if len(g.roots) == 0 {
		g.roots = nil // no workspace member in the lock: fall back to the manifests' direct deps
	}
	s.addLockGraph(g)
}

// parsePipfileLock reads Pipfile.lock: "default" is production, "develop" is development.
func (s *Scanner) parsePipfileLock(file string) {
	b, err := os.ReadFile(file)
	if err != nil {
		return
	}
	type entry struct {
		Version  string `json:"version"`
		Index    string `json:"index"`
		Git      string `json:"git"`
		Path     string `json:"path"`
		File     string `json:"file"`
		Editable bool   `json:"editable"`
	}
	var lock struct {
		Meta struct {
			Sources []struct{ Name, URL string } `json:"sources"`
		} `json:"_meta"`
		Default map[string]entry `json:"default"`
		Develop map[string]entry `json:"develop"`
	}
	if err := json.Unmarshal(b, &lock); err != nil {
		s.Warn("could not read " + s.rel(file) + ": " + err.Error())
		return
	}
	index := map[string]string{}
	for _, src := range lock.Meta.Sources {
		index[src.Name] = src.URL
	}
	for i, m := range []map[string]entry{lock.Default, lock.Develop} {
		for name, e := range m {
			d := Dep{Ecosystem: "pypi", Name: name, Version: strings.TrimPrefix(e.Version, "=="), exact: strings.HasPrefix(e.Version, "=="),
				Manifest: s.rel(file), Dev: i == 1}
			switch {
			case e.Git != "":
				d.Visibility, d.PrivateReason = "private", "git dependency "+originOf(e.Git)
			case e.Path != "" || e.File != "":
				d.Visibility, d.PrivateReason = "private", "local path "+e.Path+e.File
			case e.Index != "" && index[e.Index] != "" && !isPublicPypiURL(index[e.Index]):
				d.Visibility, d.PrivateReason = "private", "index "+originOf(index[e.Index])
			}
			s.add(d)
		}
	}
}

// parseNugetLock reads packages.lock.json (all target frameworks; "Project" entries are this repo's own).
func (s *Scanner) parseNugetLock(file string) {
	b, err := os.ReadFile(file)
	if err != nil {
		return
	}
	var lock struct {
		Dependencies map[string]map[string]struct {
			Type     string `json:"type"`
			Resolved string `json:"resolved"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(b, &lock); err != nil {
		s.Warn("could not read " + s.rel(file) + ": " + err.Error())
		return
	}
	for _, pkgs := range lock.Dependencies {
		for name, e := range pkgs {
			d := Dep{Ecosystem: "nuget", Name: name, Version: e.Resolved, exact: e.Resolved != "", Direct: e.Type == "Direct", Manifest: s.rel(file)}
			if e.Type == "Project" {
				d.Visibility, d.PrivateReason = "private", "local project"
			}
			s.add(d)
		}
	}
}

// parseGradleLockfile reads gradle.lockfile (group:artifact:version=configurations) and the older
// gradle/dependency-locks/*.lockfile (group:artifact:version). Test-only configurations make it dev.
func (s *Scanner) parseGradleLockfile(file string) {
	f, err := os.Open(file)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		t := strings.TrimSpace(sc.Text())
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "empty=") {
			continue
		}
		coord, confs, _ := strings.Cut(t, "=")
		parts := strings.Split(coord, ":")
		if len(parts) < 3 {
			continue
		}
		dev := confs != ""
		for _, c := range strings.Split(confs, ",") {
			if c != "" && !strings.Contains(strings.ToLower(c), "test") {
				dev = false
			}
		}
		s.add(Dep{Ecosystem: "maven", Name: parts[0] + ":" + parts[1], Version: parts[2], exact: true, Manifest: s.rel(file), Dev: dev})
	}
}

var gradleDecl = regexp.MustCompile(`(?m)^\s*(implementation|api|compile|runtimeOnly|runtime|compileOnly|testImplementation|testRuntimeOnly|testCompile|testCompileOnly|androidTestImplementation|kapt|ksp|annotationProcessor)\s*\(?\s*["']([^"':\s]+):([^"':\s]+)(?::([^"'\s)]+))?["']`)

// implementation group: 'g', name: 'a', version: 'v'   (Groovy map notation)
var gradleMapDecl = regexp.MustCompile(`(?m)^\s*(implementation|api|compile|runtimeOnly|runtime|testImplementation|testCompile|androidTestImplementation)\s*\(?\s*group\s*[:=]\s*["']([^"']+)["']\s*,\s*name\s*[:=]\s*["']([^"']+)["'](?:\s*,\s*version\s*[:=]\s*["']([^"']+)["'])?`)

// implementation(platform("g:a:v")) / enforcedPlatform(…): a BOM that supplies versions.
var gradlePlatform = regexp.MustCompile(`(?:enforcedP|p)latform\s*\(\s*["']([^"':\s]+):([^"':\s]+):([^"'\s)]+)["']`)

// The Spring Boot plugin imports Spring Boot's BOM: id 'org.springframework.boot' version 'X' (or the buildscript classpath).
var gradleSpringBoot = regexp.MustCompile(`id\s*\(?\s*["']org\.springframework\.boot["']\s*\)?\s*version\s*\(?\s*["']([^"']+)["']|spring-boot-gradle-plugin:([0-9][^"'\s)]*)`)

// Simple version variables: def x = '1.2', val x = "1.2", ext.x = '1.2', x: '1.2' (ext maps), set('x', '1.2').
var gradleVarDecl = regexp.MustCompile(`(?m)(?:^|[\s,\[{(.])([A-Za-z_]\w*)["']?\s*[:=]\s*["']([0-9][\w.\-+]*)["']|set\(\s*["']([A-Za-z_]\w*)["']\s*,\s*["']([0-9][\w.\-+]*)["']`)

// parseGradleBuild reads direct declarations from build.gradle[.kts]. Versions may be variables or left to a BOM;
// the resolver fills those in (resolveMaven), so they are kept as written here.
func (s *Scanner) parseGradleBuild(file string) {
	b, err := os.ReadFile(file)
	if err != nil {
		return
	}
	src := string(b)
	for _, m := range gradleVarDecl.FindAllStringSubmatch(src, -1) {
		if m[1] != "" {
			s.setMvnProp(m[1], m[2])
		} else {
			s.setMvnProp(m[3], m[4])
		}
	}
	for _, m := range gradlePlatform.FindAllStringSubmatch(src, -1) {
		s.mvnBoms = append(s.mvnBoms, [3]string{m[1], m[2], m[3]})
	}
	for _, m := range gradleSpringBoot.FindAllStringSubmatch(src, -1) {
		if v := m[1] + m[2]; v != "" && !strings.Contains(v, "$") {
			s.mvnBoms = append(s.mvnBoms, [3]string{"org.springframework.boot", "spring-boot-dependencies", v})
		}
	}
	add := func(conf, g, a, ver string) {
		ver, _, _ = strings.Cut(ver, "@") // "1.0@aar": the artifact type, not part of the version
		exact := ver != "" && !strings.ContainsAny(ver, "$+[(")
		s.add(Dep{Ecosystem: "maven", Name: g + ":" + a, Version: ver, exact: exact, Direct: true, Manifest: s.rel(file),
			Dev: strings.HasPrefix(conf, "test") || strings.HasPrefix(conf, "androidTest")})
	}
	for _, m := range gradleDecl.FindAllStringSubmatch(src, -1) {
		add(m[1], m[2], m[3], m[4])
	}
	for _, m := range gradleMapDecl.FindAllStringSubmatch(src, -1) {
		add(m[1], m[2], m[3], m[4])
	}
}

// parseGradleProperties reads gradle.properties: key=value pairs builds use as version variables.
func (s *Scanner) parseGradleProperties(file string) {
	b, err := os.ReadFile(file)
	if err != nil {
		return
	}
	for _, ln := range strings.Split(string(b), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || ln[0] == '#' || ln[0] == '!' {
			continue
		}
		k, v, ok := strings.Cut(ln, "=")
		if !ok {
			k, v, ok = strings.Cut(ln, ":")
		}
		if ok {
			s.setMvnProp(strings.TrimSpace(k), strings.TrimSpace(v))
		}
	}
}

// parseGradleCatalog reads gradle/libs.versions.toml: the libraries the build declares, with their versions.
func (s *Scanner) parseGradleCatalog(file string) {
	tables, err := readTOML(file)
	if err != nil {
		return
	}
	versions := map[string]string{}
	for _, t := range tables {
		if t.Name == "versions" {
			for k, v := range t.KV {
				versions[k] = tomlString(v)
			}
		}
	}
	for _, t := range tables {
		if t.Name != "libraries" {
			continue
		}
		for _, k := range t.Keys {
			raw := t.KV[k]
			var ga, ver string
			if in := tomlInline(raw); in != nil {
				ga = in["module"]
				if ga == "" && in["group"] != "" {
					ga = in["group"] + ":" + in["name"]
				}
				ver = in["version"]
				if r := in["version.ref"]; r != "" {
					ver = versions[r]
				}
			} else {
				parts := strings.Split(tomlString(raw), ":")
				if len(parts) >= 2 {
					ga = parts[0] + ":" + parts[1]
				}
				if len(parts) >= 3 {
					ver = parts[2]
				}
			}
			if strings.Count(ga, ":") == 1 {
				s.add(Dep{Ecosystem: "maven", Name: ga, Version: ver, exact: ver != "", Direct: true, Manifest: s.rel(file)})
			}
		}
	}
}
