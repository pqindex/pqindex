package main

import (
	"crypto/md5" // #nosec G501 -- CocoaPods/Specs shards pods by the MD5 of the name; not a security use
	"encoding/hex"
	"encoding/json"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// SwiftPM and CocoaPods without a lockfile (Package.swift without Package.resolved, Podfile without Podfile.lock),
// approximately, like the other registries: per name the first requirement met wins, at the highest version it
// allows.
//   - SwiftPM has no registry: a package is a git repository. Its versions are the repository's semver tags (listed
//     over HTTPS, no git needed); its dependencies are the .package(…) entries of Package.swift at that tag, read
//     from GitHub or GitLab. Branch and revision requirements are not followed.
//   - CocoaPods: versions from the trunk CDN's index, dependencies from each version's podspec (top level, plus the
//     default subspecs, or every subspec when it names none).

// ---- SwiftPM ----

var (
	swiftURL       = regexp.MustCompile(`url\s*:\s*"([^"]+)"`)
	swiftFrom      = regexp.MustCompile(`(?:^|[,(\s])from\s*:\s*"([^"]+)"`)
	swiftNextMajor = regexp.MustCompile(`upToNextMajor\s*\(\s*from\s*:\s*"([^"]+)"`)
	swiftNextMinor = regexp.MustCompile(`upToNextMinor\s*\(\s*from\s*:\s*"([^"]+)"`)
	swiftExact     = regexp.MustCompile(`(?:exact\s*:\s*|\.exact\s*\(\s*)"([^"]+)"`)
	swiftHalfOpen  = regexp.MustCompile(`"([^"]+)"\s*\.\.<\s*"([^"]+)"`)
	swiftClosed    = regexp.MustCompile(`"([^"]+)"\s*\.\.\.\s*"([^"]+)"`)
)

var swiftBase = map[string]string{ // where a tagged Package.swift is read: host → URL prefix (owner/repo/tag/Package.swift)
	"github.com": "https://raw.githubusercontent.com/",
	"gitlab.com": "https://gitlab.com/",
}

// swiftName turns a package URL into the name used in reports: github.com/apple/swift-crypto.
func swiftName(u string) string {
	n := strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://"), "git@"), "/"), ".git")
	return strings.Replace(n, ":", "/", 1)
}

func semverBump(v string, i int) string {
	p := strings.Split(strings.TrimPrefix(v, "v"), ".")
	for len(p) < 3 {
		p = append(p, "0")
	}
	n, _ := strconv.Atoi(p[i])
	p[i] = strconv.Itoa(n + 1)
	for j := i + 1; j < 3; j++ {
		p[j] = "0"
	}
	return strings.Join(p[:3], ".")
}

// swiftDeps reads the entries of a Package.swift's package-level dependencies array (dependencies: [ … ], and any
// `dependencies += [ … ]`), whatever function builds each entry (.package(url:…), or a helper taking url: and from:).
// It returns the requirements as npm-style ranges, and how many entries it could not read (a branch, a revision, a
// URL held in a variable): those leave the tree incomplete. Local path entries are skipped.
func swiftDeps(src string) (reqs []regReq, unread int) {
	src = swiftStripComments(src)
	for _, arr := range swiftDepArrays(src) {
		for _, entry := range swiftSplitTop(arr) {
			if strings.TrimSpace(entry) == "" {
				continue
			}
			u := swiftURL.FindStringSubmatch(entry)
			if u == nil {
				if !strings.Contains(entry, "path:") {
					unread++
				}
				continue
			}
			var spec string
			switch {
			case swiftNextMinor.MatchString(entry):
				v := swiftNextMinor.FindStringSubmatch(entry)[1]
				spec = ">=" + v + " <" + semverBump(v, 1)
			case swiftNextMajor.MatchString(entry):
				v := swiftNextMajor.FindStringSubmatch(entry)[1]
				spec = ">=" + v + " <" + semverBump(v, 0)
			case swiftExact.MatchString(entry):
				spec = swiftExact.FindStringSubmatch(entry)[1]
			case swiftHalfOpen.MatchString(entry):
				m := swiftHalfOpen.FindStringSubmatch(entry)
				spec = ">=" + m[1] + " <" + m[2]
			case swiftClosed.MatchString(entry):
				m := swiftClosed.FindStringSubmatch(entry)
				spec = ">=" + m[1] + " <=" + m[2]
			case swiftFrom.MatchString(entry):
				v := swiftFrom.FindStringSubmatch(entry)[1]
				spec = ">=" + v + " <" + semverBump(v, 0)
			default:
				unread++ // branch:, revision:, or a requirement held in a variable
				continue
			}
			reqs = append(reqs, regReq{name: swiftName(u[1]), spec: spec})
		}
	}
	return reqs, unread
}

var swiftDepsStart = regexp.MustCompile(`\bdependencies\s*(?::|\+=|\.append\(\s*contentsOf\s*:)\s*\[`)

// swiftDepArrays returns the contents of the package-level dependency arrays: the first `dependencies: [` of the
// Package(…) call (before its targets), plus `dependencies += [ … ]` additions. Target dependencies are not packages.
func swiftDepArrays(src string) []string {
	var out []string
	// The Package(…) call's own dependencies: argument (a top-level argument, so not a target's or a product's).
	if pkg := regexp.MustCompile(`\bPackage\s*\(`).FindStringIndex(src); pkg != nil {
		if args, ok := swiftBalanced(src, pkg[1]-1); ok {
			for _, a := range swiftSplitTop(args) {
				a = strings.TrimSpace(a)
				if strings.HasPrefix(a, "dependencies") {
					if k := strings.Index(a, "["); k >= 0 {
						if body, ok := swiftBalanced(a, k); ok {
							out = append(out, body)
						}
					}
				}
			}
		}
	}
	// Additions after the call: package.dependencies += [ … ] / .append(contentsOf: [ … ]).
	for _, m := range swiftDepsStart.FindAllStringIndex(src, -1) {
		if strings.HasPrefix(strings.TrimSpace(src[m[0]+len("dependencies"):m[1]]), ":") {
			continue
		}
		if body, ok := swiftBalanced(src, m[1]-1); ok {
			out = append(out, body)
		}
	}
	return out
}

// swiftBalanced returns the text inside the bracket opening at src[open], skipping strings.
func swiftBalanced(src string, open int) (string, bool) {
	depth, inStr := 0, false
	for i := open; i < len(src); i++ {
		c := src[i]
		switch {
		case inStr:
			if c == '\\' {
				i++
			} else if c == '"' {
				inStr = false
			}
		case c == '"':
			inStr = true
		case c == '[' || c == '(' || c == '{':
			depth++
		case c == ']' || c == ')' || c == '}':
			depth--
			if depth == 0 {
				return src[open+1 : i], true
			}
		}
	}
	return "", false
}

// swiftSplitTop splits an array's contents at its top-level commas.
func swiftSplitTop(s string) []string {
	var out []string
	depth, inStr, start := 0, false, 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inStr:
			if c == '\\' {
				i++
			} else if c == '"' {
				inStr = false
			}
		case c == '"':
			inStr = true
		case c == '[' || c == '(' || c == '{':
			depth++
		case c == ']' || c == ')' || c == '}':
			depth--
		case c == ',' && depth == 0:
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

var swiftLineComment = regexp.MustCompile(`(?m)^\s*//.*$`)

func swiftStripComments(s string) string { return swiftLineComment.ReplaceAllString(s, "") }

// parsePackageSwift reads a Package.swift's dependencies (when there is no Package.resolved to read them from).
func (s *Scanner) parsePackageSwift(file string) {
	b, err := os.ReadFile(file)
	if err != nil {
		return
	}
	reqs, unread := swiftDeps(string(b))
	if len(reqs) == 0 && unread == 0 && swiftURL.Match(b) {
		unread = 1 // a package URL the parser didn't place: never call such a tree complete
	}
	s.unreadDirects["swiftpm"] += unread
	for _, r := range reqs {
		d := Dep{Ecosystem: "swiftpm", Name: r.name, Version: r.spec, Direct: true, Manifest: s.rel(file)}
		if host := strings.Split(r.name, "/")[0]; swiftBase[host] == "" {
			d.Visibility, d.PrivateReason = "private", "repository "+host
		}
		s.add(d)
	}
}

var gitBase = "https://" // tests point it at a local server

var gitTag = regexp.MustCompile(`refs/tags/(v?(\d+(?:\.\d+){1,2})(-[0-9A-Za-z.\-]+)?)\x00?\n?`)

// gitTags lists a repository's semver tags (version → tag name) over git's HTTPS protocol.
func gitTags(name string) (map[string]string, bool) {
	b, err := fetchCached(gitBase+name+".git/info/refs?service=git-upload-pack", false)
	if err != nil {
		return nil, strings.Contains(err.Error(), "404") || strings.Contains(err.Error(), "401")
	}
	out := map[string]string{}
	for _, m := range gitTag.FindAllStringSubmatch(string(b), -1) {
		tag := strings.TrimSuffix(m[1], "^{}")
		v := m[2]
		if strings.Count(v, ".") == 1 {
			v += ".0"
		}
		out[v+m[3]] = tag
	}
	return out, false
}

func swiftPick(r regReq) regPicked {
	host := strings.Split(r.name, "/")[0]
	if swiftBase[host] == "" {
		return regPicked{skip: true}
	}
	rng, ok := npmRange(r.spec)
	if !ok {
		return regPicked{}
	}
	tags, gone := gitTags(r.name)
	if gone { // the repository is gone or private: it can't be checked, the rest of the tree still resolves
		resolveDebug("swiftpm", "repository not found (left unchecked)", r.name, r.spec, r.manifest)
		return regPicked{skip: true}
	}
	vs := make([]string, 0, len(tags))
	for v := range tags {
		vs = append(vs, v)
	}
	v := pickHighest(vs, rng, semverStable, nil)
	if v == "" {
		return regPicked{}
	}
	repo := strings.TrimPrefix(r.name, host+"/")
	u := swiftBase[host] + repo + "/" + tags[v] + "/Package.swift"
	if host == "gitlab.com" {
		u = swiftBase[host] + repo + "/-/raw/" + tags[v] + "/Package.swift"
	}
	out := regPicked{version: v}
	if b, err := fetchCached(u, true); err == nil {
		out.deps, _ = swiftDeps(string(b))
	}
	return out
}

func (s *Scanner) resolveSwiftPM(directs []*Dep) bool {
	reqs := directReqs(directs, nil)
	return s.resolveRegistry("swiftpm", "git tags", reqs, swiftPick) && s.unreadDirects["swiftpm"] == 0
}

// ---- CocoaPods ----

var cocoaCDN = "https://cdn.cocoapods.org/"

var (
	podDecl  = regexp.MustCompile(`(?m)^\s*pod\s+['"]([^'"]+)['"]\s*(.*)$`)
	podReqTk = regexp.MustCompile(`['"]\s*(~>|>=|<=|>|<|=)?\s*([0-9][\w.\-]*)\s*['"]`)
)

func podShard(name string) string {
	h := md5.Sum([]byte(name)) // #nosec G401 -- the Specs repo layout, not a hash anyone relies on for integrity
	x := hex.EncodeToString(h[:])
	return x[0:1] + "/" + x[1:2] + "/" + x[2:3]
}

// podRange turns CocoaPods requirements ("~> 1.2", ">= 1.0", "1.0") into an npm-style range.
func podRange(reqs []string) string {
	var parts []string
	for _, r := range reqs {
		m := podReqTk.FindStringSubmatch(`"` + strings.TrimSpace(r) + `"`)
		if m == nil {
			continue
		}
		op, v := m[1], m[2]
		switch op {
		case "~>":
			segs := strings.Split(v, ".")
			hi := ""
			if len(segs) <= 1 {
				hi = semverBump(v, 0)
			} else {
				hi = semverBump(v, len(segs)-2)
			}
			parts = append(parts, ">="+v, "<"+hi)
		case "", "=":
			parts = append(parts, v)
		default:
			parts = append(parts, op+v)
		}
	}
	return strings.Join(parts, " ")
}

// parsePodfile reads a Podfile's pods (when there is no Podfile.lock). Pods from a git repository or a path are
// private; a subspec counts as its pod.
func (s *Scanner) parsePodfile(file string) {
	b, err := os.ReadFile(file)
	if err != nil {
		return
	}
	for _, m := range podDecl.FindAllStringSubmatch(string(b), -1) {
		name, rest := strings.Split(m[1], "/")[0], m[2]
		d := Dep{Ecosystem: "cocoapods", Name: name, Direct: true, Manifest: s.rel(file)}
		if strings.Contains(rest, ":git") || strings.Contains(rest, ":path") || strings.Contains(rest, ":podspec") {
			d.Visibility, d.PrivateReason = "private", "git or path source"
		} else {
			var reqs []string
			for _, t := range podReqTk.FindAllString(strings.Split(rest, ":")[0], -1) {
				reqs = append(reqs, strings.Trim(t, `'"`))
			}
			d.Version = podRange(reqs)
		}
		s.add(d)
	}
}

type podspec struct {
	Name         string              `json:"name"`
	Dependencies map[string][]string `json:"dependencies"`
	Default      json.RawMessage     `json:"default_subspecs"`
	Subspecs     []struct {
		Name         string              `json:"name"`
		Dependencies map[string][]string `json:"dependencies"`
	} `json:"subspecs"`
}

func podPick(r regReq) regPicked {
	shard := podShard(r.name)
	idx, err := fetchCached(cocoaCDN+"all_pods_versions_"+strings.ReplaceAll(shard, "/", "_")+".txt", false)
	if err != nil {
		return regPicked{}
	}
	var pod string
	var vs []string
	for _, ln := range strings.Split(string(idx), "\n") {
		f := strings.Split(strings.TrimSpace(ln), "/")
		if len(f) > 1 && strings.EqualFold(f[0], r.name) {
			pod, vs = f[0], f[1:]
			break
		}
	}
	if pod == "" { // not on CocoaPods trunk: can't be checked, the rest of the tree still resolves
		resolveDebug("cocoapods", "not on trunk (left unchecked)", r.name, r.spec, r.manifest)
		return regPicked{skip: true}
	}
	rng, ok := npmRange(r.spec)
	if !ok {
		return regPicked{}
	}
	v := pickHighest(vs, rng, semverStable, nil)
	if v == "" {
		return regPicked{}
	}
	out := regPicked{name: pod, version: v}
	b, err := fetchCached(cocoaCDN+"Specs/"+shard+"/"+pod+"/"+v+"/"+pod+".podspec.json", true)
	if err != nil {
		return out
	}
	var ps podspec
	if json.Unmarshal(b, &ps) != nil {
		return out
	}
	var defaults []string
	if json.Unmarshal(ps.Default, &defaults) != nil {
		var one string
		if json.Unmarshal(ps.Default, &one) == nil && one != "" {
			defaults = []string{one}
		}
	}
	add := func(deps map[string][]string) {
		for dn, reqs := range deps {
			base := strings.Split(dn, "/")[0]
			if strings.EqualFold(base, pod) {
				continue // its own subspec
			}
			out.deps = append(out.deps, regReq{name: base, spec: podRange(reqs)})
		}
	}
	add(ps.Dependencies)
	for _, sub := range ps.Subspecs {
		use := len(defaults) == 0
		for _, d := range defaults {
			use = use || d == sub.Name
		}
		if use {
			add(sub.Dependencies)
		}
	}
	sortReqs(out.deps)
	return out
}

func (s *Scanner) resolveCocoaPods(directs []*Dep) bool {
	return s.resolveRegistry("cocoapods", "CocoaPods trunk", directReqs(directs, nil), podPick)
}
