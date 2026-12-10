package main

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Runtimes: code that opens TLS connections through its platform gets the key exchange of that platform's TLS
// stack, which is set by a version: the Node release (its bundled OpenSSL), the JDK, or the OpenSSL of the base
// image (Python, .NET on Linux, Ruby, PHP, C). The scanner finds the version a repo runs on and reports it as a
// platform package (system:node, system:java-jdk, system:openssl) whose status comes from the catalogue entry's
// pq_since rule, the same way go.mod's go line becomes go-stdlib. A runtime is reported only when TLS use needs it.

type runtimeHit struct {
	platform string // catalogue name under "system": node | java-jdk | openssl
	version  string // "" when the source names the runtime but not a version we can read
	source   string // relative file
	rank     int    // 3 deployed (Dockerfile), 2 pinned (.nvmrc, .tool-versions), 1 declared minimum (engines, compile target)
	image    string // base image, for the explanation
}

func (s *Scanner) addRuntime(h runtimeHit) { s.runtimes = append(s.runtimes, h) }

// pickRuntime: the strongest source with a known version wins; within it, the oldest version (the worst case).
func (s *Scanner) pickRuntime(platform string) (runtimeHit, bool) {
	var hits []runtimeHit
	for _, h := range s.runtimes {
		if h.platform == platform {
			hits = append(hits, h)
		}
	}
	if len(hits) == 0 {
		return runtimeHit{}, false
	}
	sort.SliceStable(hits, func(i, j int) bool {
		a, b := hits[i], hits[j]
		if (a.version != "") != (b.version != "") {
			return a.version != ""
		}
		if a.rank != b.rank {
			return a.rank > b.rank
		}
		return compareVersions(a.version, b.version) < 0
	})
	return hits[0], true
}

func isDockerfile(name string) bool {
	return name == "Dockerfile" || name == "Containerfile" || strings.HasPrefix(name, "Dockerfile.") || strings.HasSuffix(name, ".Dockerfile") || strings.HasSuffix(name, ".dockerfile")
}

var (
	dockerArg  = regexp.MustCompile(`(?i)^\s*ARG\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"?([^"\s]+)"?`)
	dockerFrom = regexp.MustCompile(`(?i)^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)`)
	dockerVar  = regexp.MustCompile(`\$\{?([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}?`)
	leadNum    = regexp.MustCompile(`^v?(\d+(?:\.\d+)*)`)
)

// parseDockerfile reads the final stage's base image (the one that ships), filling ARG defaults.
func (s *Scanner) parseDockerfile(file string) {
	if strings.Contains(filepath.ToSlash(file), "/.devcontainer/") || nonProductPath(s.rel(file)) {
		return // a development container, test or example image: not what runs in production
	}
	f, err := os.Open(file)
	if err != nil {
		return
	}
	defer f.Close()
	args := map[string]string{}
	last := ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if m := dockerArg.FindStringSubmatch(line); m != nil {
			args[m[1]] = m[2]
		}
		if m := dockerFrom.FindStringSubmatch(line); m != nil {
			last = dockerVar.ReplaceAllStringFunc(m[1], func(v string) string {
				mm := dockerVar.FindStringSubmatch(v)
				if val, ok := args[mm[1]]; ok {
					return val
				}
				return mm[2]
			})
		}
	}
	if last == "" || strings.EqualFold(last, "scratch") {
		return
	}
	s.imageRuntimes(last, s.rel(file))
}

// imageRuntimes maps a base image to the runtimes it fixes.
func (s *Scanner) imageRuntimes(image, source string) {
	ref := strings.SplitN(image, "@", 2)[0]
	repo, tag := ref, ""
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		repo, tag = ref[:i], ref[i+1:]
	}
	base := strings.ToLower(repo[strings.LastIndex(repo, "/")+1:])
	tagNum := ""
	if m := leadNum.FindStringSubmatch(tag); m != nil {
		tagNum = m[1]
	}
	hit := func(platform, version string) {
		s.addRuntime(runtimeHit{platform: platform, version: version, source: source, rank: 3, image: image})
	}
	switch {
	case base == "node":
		hit("node", tagNum)
	case strings.HasPrefix(base, "nodejs") && strings.Contains(repo, "distroless"): // gcr.io/distroless/nodejs22-debian12
		hit("node", leadNum.FindString(strings.TrimPrefix(base, "nodejs")))
	case base == "eclipse-temurin" || base == "openjdk" || base == "amazoncorretto" || strings.HasPrefix(base, "zulu-openjdk") ||
		base == "ibm-semeru-runtimes" || base == "sapmachine" || (base == "jdk" && strings.Contains(repo, "openjdk")):
		hit("java-jdk", javaMajor(tagNum, tag))
	case strings.HasPrefix(base, "java") && strings.Contains(repo, "distroless"): // gcr.io/distroless/java21-debian12
		hit("java-jdk", leadNum.FindString(strings.TrimPrefix(base, "java")))
	}
	if v, ok := distroOpenSSL(base, tag); ok {
		hit("openssl", v)
	} else {
		hit("openssl", "") // an image whose OpenSSL we can't name: say so rather than guess
	}
}

// javaMajor: "21.0.2_13-jdk" → 21, "8u342-jre" → 8, "1.8" → 8.
func javaMajor(num, tag string) string {
	if strings.HasPrefix(num, "1.") {
		return strings.SplitN(num[2:], ".", 2)[0]
	}
	if num == "" {
		return ""
	}
	return strings.SplitN(num, ".", 2)[0]
}

// distroOpenSSL knows only versions checked against the distributions' package indexes (2026-12):
// Debian 12 3.0, Debian 13 3.5, Ubuntu 22.04 3.0, Ubuntu 24.04 3.0.13, Alpine 3.22 3.5.
func distroOpenSSL(base, tag string) (string, bool) {
	t := strings.ToLower(tag)
	switch {
	case strings.Contains(t, "trixie") || strings.Contains(t, "debian13") || (base == "debian" && strings.HasPrefix(t, "13")):
		return "3.5", true
	case strings.Contains(t, "bookworm") || strings.Contains(t, "debian12") || (base == "debian" && strings.HasPrefix(t, "12")):
		return "3.0", true
	case strings.Contains(t, "noble") || strings.Contains(t, "jammy") || (base == "ubuntu" && (strings.HasPrefix(t, "24.04") || strings.HasPrefix(t, "22.04"))):
		return "3.0", true
	case strings.Contains(t, "alpine3.22") || (base == "alpine" && strings.HasPrefix(t, "3.22")):
		return "3.5", true
	}
	return "", false
}

// parseRuntimeFiles reads version pins that sit beside the code (rank 2) and declared minimums (rank 1).
func (s *Scanner) parseRuntimeFiles(dir string, names map[string]bool) {
	read := func(n string) string { b, _ := os.ReadFile(filepath.Join(dir, n)); return strings.TrimSpace(string(b)) }
	for _, n := range []string{".nvmrc", ".node-version"} {
		if names[n] {
			first := strings.SplitN(read(n), "\n", 2)[0]
			v := ""
			if m := leadNum.FindStringSubmatch(strings.TrimSpace(first)); m != nil {
				v = m[1]
			}
			s.addRuntime(runtimeHit{platform: "node", version: v, source: s.rel(filepath.Join(dir, n)), rank: 2})
		}
	}
	if names[".tool-versions"] {
		for _, l := range strings.Split(read(".tool-versions"), "\n") {
			f := strings.Fields(l)
			if len(f) < 2 {
				continue
			}
			switch f[0] {
			case "nodejs", "node":
				s.addRuntime(runtimeHit{platform: "node", version: leadNum.FindString(strings.TrimPrefix(f[1], "v")), source: s.rel(filepath.Join(dir, ".tool-versions")), rank: 2})
			case "java":
				s.addRuntime(runtimeHit{platform: "java-jdk", version: javaMajor(leadNum.FindString(regexp.MustCompile(`\d.*`).FindString(f[1])), f[1]), source: s.rel(filepath.Join(dir, ".tool-versions")), rank: 2})
			}
		}
	}
	if names[".sdkmanrc"] {
		for _, l := range strings.Split(read(".sdkmanrc"), "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(l), "java="); ok {
				s.addRuntime(runtimeHit{platform: "java-jdk", version: javaMajor(leadNum.FindString(v), v), source: s.rel(filepath.Join(dir, ".sdkmanrc")), rank: 2})
			}
		}
	}
	if names["package.json"] {
		var pj struct {
			Engines map[string]string `json:"engines"`
		}
		if b, err := os.ReadFile(filepath.Join(dir, "package.json")); err == nil && json.Unmarshal(b, &pj) == nil && pj.Engines["node"] != "" {
			s.addRuntime(runtimeHit{platform: "node", version: enginesMinimum(pj.Engines["node"]), source: s.rel(filepath.Join(dir, "package.json")) + " (engines)", rank: 1})
		}
	}
	if names["pom.xml"] {
		b, _ := os.ReadFile(filepath.Join(dir, "pom.xml"))
		if m := pomJava.FindSubmatch(b); m != nil {
			s.addRuntime(runtimeHit{platform: "java-jdk", version: javaMajor(string(m[1]), ""), source: s.rel(filepath.Join(dir, "pom.xml")), rank: 1})
		}
	}
	for _, n := range []string{"build.gradle", "build.gradle.kts"} {
		if names[n] {
			b, _ := os.ReadFile(filepath.Join(dir, n))
			if m := gradleJava.FindSubmatch(b); m != nil {
				v := string(m[1])
				if v == "" {
					v = string(m[2])
				}
				s.addRuntime(runtimeHit{platform: "java-jdk", version: javaMajor(strings.ReplaceAll(v, "_", "."), ""), source: s.rel(filepath.Join(dir, n)), rank: 1})
			}
		}
	}
}

var (
	pomJava    = regexp.MustCompile(`<(?:maven\.compiler\.release|maven\.compiler\.target|java\.version|release)>\s*(\d+(?:\.\d+)?)\s*<`)
	gradleJava = regexp.MustCompile(`JavaLanguageVersion\.of\(\s*(\d+)\s*\)|(?:sourceCompatibility|targetCompatibility|jvmTarget)\s*=\s*(?:JavaVersion\.VERSION_)?["']?(\d+(?:[._]\d+)?)`)
)

// enginesMinimum: the lowest Node a range admits, as an explicit version (">=18" → "18.0.0"; "22.x" floats → "22").
func enginesMinimum(r string) string {
	low := ""
	for _, alt := range strings.Split(r, "||") {
		alt = strings.TrimSpace(alt)
		m := leadNum.FindStringSubmatch(strings.TrimLeft(alt, ">=^~ v"))
		if m == nil {
			continue
		}
		v := m[1]
		if !strings.Contains(alt, ".x") && !strings.Contains(v, ".") {
			v += ".0.0" // ">=22" admits 22.0.0
		}
		if low == "" || compareVersions(v, low) < 0 {
			low = v
		}
	}
	return low
}

// Which platform TLS stack a language's code, or a registry's packages, run on.
var tlsPlatformByExt = map[string]string{
	".js": "node", ".mjs": "node", ".cjs": "node", ".ts": "node", ".tsx": "node", ".jsx": "node", ".mts": "node", ".cts": "node",
	".java": "java-jdk", ".kt": "java-jdk", ".scala": "java-jdk",
	".py": "openssl", ".cs": "openssl", ".rb": "openssl", ".php": "openssl", ".c": "openssl", ".cc": "openssl", ".cpp": "openssl", ".h": "openssl",
}
var tlsPlatformByEco = map[string]string{"npm": "node", "maven": "java-jdk", "pypi": "openssl", "nuget": "openssl", "rubygems": "openssl", "packagist": "openssl"}

var runtimeLabel = map[string]string{"node": "Node.js", "java-jdk": "Java", "openssl": "the base image's OpenSSL"}

// runtimeRows builds one platform package per TLS stack the repo's code (or its TLS-using dependencies) runs on.
func (s *Scanner) runtimeRows(pkgs []ReportPackage) []ReportPackage {
	type scope struct {
		evidence []Evidence
		via      []string
	}
	need := map[string]*scope{}
	get := func(p string) *scope {
		if need[p] == nil {
			need[p] = &scope{}
		}
		return need[p]
	}
	for _, p := range pkgs {
		for _, e := range p.TLS {
			if plat := tlsPlatformByExt[strings.ToLower(filepath.Ext(e.File))]; plat != "" && len(get(plat).evidence) < 3 {
				get(plat).evidence = append(get(plat).evidence, e)
			}
		}
		if p.Visibility == "public" && !p.Dev {
			if e := s.Catalog.Lookup(p.Ecosystem, p.Name); e != nil && e.TLS {
				if plat := tlsPlatformByEco[p.Ecosystem]; plat != "" && len(get(plat).via) < 5 {
					get(plat).via = append(get(plat).via, p.Name)
				}
			}
		}
	}
	// A configured group list is TLS use on that platform in its own right.
	s.collectRuntimePins()
	for _, p := range s.pins {
		get(p.platform)
	}
	var out []ReportPackage
	for _, plat := range []string{"node", "java-jdk", "openssl"} {
		if sc := need[plat]; sc != nil {
			out = append(out, s.runtimeRow(plat, sc.via, sc.evidence))
		}
	}
	return out
}

// runtimeRow judges one TLS platform from the runtime version the repo declares: the row runtimeRows adds, and the
// verdict a compare uses for packages that follow the runtime (compare.go).
func (s *Scanner) runtimeRow(plat string, via []string, evidence []Evidence) ReportPackage {
	h, found := s.pickRuntime(plat)
	rp := ReportPackage{Ecosystem: "system", Name: plat, Version: h.version, Direct: true, Visibility: "public", Manifest: h.source,
		Source: "runtime", Algorithms: []string{}, Via: via, Evidence: evidence, Status: "unknown"}
	if rp.Via == nil {
		rp.Via = []string{}
	}
	if rp.Evidence == nil {
		rp.Evidence = []Evidence{}
	}
	e := s.Catalog.Lookup("system", plat)
	switch {
	case !found || (h.version == "" && h.image == ""):
		rp.reason = "TLS through " + runtimeLabel[plat] + ", runtime version not declared (add " + map[string]string{"node": "engines, .nvmrc or a Dockerfile", "java-jdk": "a Dockerfile or the compiler release", "openssl": "a Dockerfile with a named base image"}[plat] + ")"
	case h.version == "":
		rp.reason = "TLS through " + runtimeLabel[plat] + "; base image " + h.image + " does not name a version pqindex can read"
	case e == nil:
		rp.reason = runtimeLabel[plat] + " " + h.version + ": not in this catalogue"
	default:
		st, why := catalogStatus(e, h.version)
		rp.Status, rp.Algorithms = st, e.Algorithms
		name := runtimeLabel[plat] + " " + h.version
		if h.image != "" && plat == "openssl" {
			name = "OpenSSL " + h.version + " in " + h.image
		}
		if st == "vulnerable" {
			rp.reason = name + " (from " + h.source + "): classical TLS key exchange"
			if why != "" && e.PQSince != nil {
				rp.reason += "; hybrid by default from " + strings.ReplaceAll(*e.PQSince, " || ", " / ")
			}
		} else {
			rp.reason = name + " (from " + h.source + "): hybrid TLS key exchange by default; certificates stay classical"
		}
	}
	s.applyPins(&rp)
	return rp
}

// verdictFor answers, per ecosystem, what this repo's runtime does for TLS key exchange: Go from the go-stdlib row,
// the others from the runtime row the scan built, or judged now from the declared version.
func (s *Scanner) verdictFor(report *Report) runtimeVerdict {
	return func(eco string) ReportPackage {
		plat, name := tlsPlatformByEco[eco], ""
		if eco == "go" {
			name = "go-stdlib"
		} else if plat == "" {
			return ReportPackage{Status: "unknown", reason: "no runtime check for " + eco}
		}
		for _, p := range report.Packages {
			if (eco == "go" && p.Ecosystem == "go" && p.Name == name) || (p.Ecosystem == "system" && p.Name == plat) {
				return p
			}
		}
		if eco == "go" {
			return ReportPackage{Status: "unknown", reason: "no Go module in this repo"}
		}
		return s.runtimeRow(plat, nil, nil)
	}
}
