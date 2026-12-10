package main

import (
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// pip, approximately: for each requirement the newest release that satisfies its specifier (pre-releases and fully
// yanked releases left out), then that release's Requires-Dist, evaluated for CPython 3.12 on 64-bit Linux. The first
// version chosen for a name wins (pip backtracks on conflicts; this does not).

var pyEnv = map[string]string{"python_version": "3.12", "python_full_version": "3.12.0", "sys_platform": "linux",
	"platform_system": "Linux", "os_name": "posix", "platform_machine": "x86_64", "implementation_name": "cpython",
	"platform_python_implementation": "CPython", "extra": ""}

var pep508 = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*\(?([^;)]*)\)?\s*(?:;(.*))?$`)
var preRelease = regexp.MustCompile(`(?i)(a|b|rc|alpha|beta|pre|dev|c)\d*`)

type pyReq struct {
	name, spec string
	dev        bool
}

func (s *Scanner) resolvePyPI(directs []*Dep) bool {
	resolved := map[string]string{}
	ok := true
	var level []pyReq
	for _, d := range directs {
		level = append(level, pyReq{d.Name, d.Version, d.Dev})
	}
	for depth := 0; depth < resolveMaxDepth && len(level) > 0 && len(resolved) < resolveMaxPackages; depth++ {
		var todo []pyReq
		for _, r := range level {
			if _, done := resolved[normName("pypi", r.name)]; !done {
				todo = append(todo, r)
				resolved[normName("pypi", r.name)] = "" // claimed: first requirement for a name wins
			}
		}
		type out struct {
			version  string
			requires []string
		}
		results := make([]out, len(todo))
		var wg sync.WaitGroup
		sem := make(chan struct{}, 8)
		for i, r := range todo {
			wg.Add(1)
			go func(i int, r pyReq) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				v := pyPick(r.name, r.spec)
				if v == "" {
					return
				}
				results[i] = out{v, pyRequires(r.name, v)}
			}(i, r)
		}
		wg.Wait()
		var next []pyReq
		for i, r := range todo {
			res := results[i]
			if res.version == "" {
				if depth == 0 && pyUncheckable(r.name, r.spec) {
					resolveDebug("pypi", "not on PyPI or not a requirement (left out)", r.name, r.spec, "")
				} else if depth == 0 {
					ok = false
					resolveDebug("pypi", "no version satisfies", r.name, r.spec, "")
				}
				continue
			}
			resolved[normName("pypi", r.name)] = res.version
			if depth == 0 {
				s.add(Dep{Ecosystem: "pypi", Name: r.name, Version: res.version, exact: true, Direct: true, Dev: r.dev})
			} else {
				s.add(Dep{Ecosystem: "pypi", Name: r.name, Version: res.version, exact: true, Dev: r.dev, Manifest: "resolved from PyPI"})
			}
			for _, req := range res.requires {
				m := pep508.FindStringSubmatch(req)
				if m == nil || (m[4] != "" && !markerTrue(m[4])) {
					continue
				}
				next = append(next, pyReq{m[1], strings.TrimSpace(m[3]), r.dev})
			}
		}
		level = next
	}
	return ok
}

// pyPick returns the newest release of name that satisfies spec ("" or "1.2" for an exact pin, or ">=1,<2").
func pyPick(name, spec string) string {
	spec = strings.TrimSpace(spec)
	if !pySpecValid(spec) {
		return ""
	}
	if spec != "" && !strings.ContainsAny(spec, "<>=!~,*") {
		return spec // an exact pin
	}
	b, err := fetchCached(pypiBase+url.PathEscape(name)+"/json", false)
	if err != nil {
		if strings.Contains(err.Error(), "404") {
			pyMissing.Store(normName("pypi", name), true)
		}
		return ""
	}
	var idx struct {
		Releases map[string][]struct {
			Yanked bool `json:"yanked"`
		} `json:"releases"`
	}
	if json.Unmarshal(b, &idx) != nil {
		return ""
	}
	// Pre-releases count when the specifier names one, or when nothing else satisfies it (PEP 440).
	var vs, pre []string
	anyLive := false
	defer func() {
		if !anyLive { // a name with no installable release at all (like "pil"): nothing to check
			pyMissing.Store(normName("pypi", name), true)
		}
	}()
	for v, files := range idx.Releases {
		live := false
		for _, f := range files {
			live = live || !f.Yanked
		}
		anyLive = anyLive || live
		if !live || !pySatisfies(v, spec) {
			continue
		}
		if preRelease.MatchString(v) {
			pre = append(pre, v)
		} else {
			vs = append(vs, v)
		}
	}
	if len(vs) == 0 || preRelease.MatchString(spec) {
		vs = append(vs, pre...)
	}
	if len(vs) == 0 {
		return ""
	}
	sort.Slice(vs, func(i, j int) bool { return pyCompare(vs[i], vs[j]) > 0 })
	return vs[0]
}

func pyRequires(name, v string) []string {
	b, err := fetchCached(pypiBase+url.PathEscape(name)+"/"+url.PathEscape(v)+"/json", true)
	if err != nil {
		return nil
	}
	var meta struct {
		Info struct {
			RequiresDist []string `json:"requires_dist"`
		} `json:"info"`
	}
	json.Unmarshal(b, &meta)
	return meta.Info.RequiresDist
}

// pySatisfies checks a version against a PEP 440 specifier set (the common operators; === is treated as ==).
func pySatisfies(v, spec string) bool {
	for _, c := range strings.Split(spec, ",") {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		op := ""
		for _, o := range []string{"===", "~=", "==", "!=", "<=", ">=", "<", ">"} {
			if strings.HasPrefix(c, o) {
				op = o
				break
			}
		}
		want := strings.TrimSpace(strings.TrimPrefix(c, op))
		cmp := compareVersions(v, strings.TrimSuffix(want, ".*"))
		wild := strings.HasSuffix(want, ".*")
		switch op {
		case "==", "===", "":
			if wild && !strings.HasPrefix(v+".", strings.TrimSuffix(want, "*")) || !wild && cmp != 0 {
				return false
			}
		case "!=":
			if wild && strings.HasPrefix(v+".", strings.TrimSuffix(want, "*")) || !wild && cmp == 0 {
				return false
			}
		case "<=":
			if cmp > 0 {
				return false
			}
		case ">=":
			if cmp < 0 {
				return false
			}
		case "<":
			if cmp >= 0 {
				return false
			}
		case ">":
			if cmp <= 0 {
				return false
			}
		case "~=": // ~=1.4.2 means >=1.4.2, ==1.4.*
			parts := strings.Split(want, ".")
			if cmp < 0 || len(parts) < 2 || !strings.HasPrefix(v+".", strings.Join(parts[:len(parts)-1], ".")+".") {
				return false
			}
		}
	}
	return true
}

// markerTrue evaluates a PEP 508 environment marker for pyEnv. What it can't parse counts as true: include the
// dependency rather than drop it.
func markerTrue(m string) bool {
	toks := regexp.MustCompile(`\s*("[^"]*"|'[^']*'|===|==|!=|<=|>=|~=|<|>|\(|\)|not\s+in\b|\w[\w.]*)`).FindAllStringSubmatch(m, -1)
	p := &markerParser{}
	for _, t := range toks {
		p.toks = append(p.toks, strings.TrimSpace(t[1]))
	}
	v, ok := p.or()
	return !ok || p.i < len(p.toks) || v
}

type markerParser struct {
	toks []string
	i    int
}

func (p *markerParser) peek() string {
	if p.i < len(p.toks) {
		return p.toks[p.i]
	}
	return ""
}

func (p *markerParser) or() (bool, bool) {
	v, ok := p.and()
	for ok && p.peek() == "or" {
		p.i++
		w, ok2 := p.and()
		v, ok = v || w, ok2
	}
	return v, ok
}

func (p *markerParser) and() (bool, bool) {
	v, ok := p.atom()
	for ok && p.peek() == "and" {
		p.i++
		w, ok2 := p.atom()
		v, ok = v && w, ok2
	}
	return v, ok
}

func (p *markerParser) atom() (bool, bool) {
	if p.peek() == "(" {
		p.i++
		v, ok := p.or()
		if p.peek() != ")" {
			return false, false
		}
		p.i++
		return v, ok
	}
	if p.i+2 >= len(p.toks) {
		return false, false
	}
	l, op, r := p.value(p.toks[p.i]), strings.Join(strings.Fields(p.toks[p.i+1]), " "), p.value(p.toks[p.i+2])
	p.i += 3
	switch op {
	case "==", "===":
		return l == r, true
	case "!=":
		return l != r, true
	case "in":
		return strings.Contains(r, l), true
	case "not in":
		return !strings.Contains(r, l), true
	case "<", "<=", ">", ">=", "~=":
		return pySatisfies(l, op+r), true
	}
	return false, false
}

func (p *markerParser) value(t string) string {
	if len(t) >= 2 && (t[0] == '"' || t[0] == '\'') {
		return t[1 : len(t)-1]
	}
	return pyEnv[t]
}

// pyMissing: names PyPI answered 404 for (a module name written as a requirement, like "pil" or "abc", or a
// package that was removed). They can't be checked; the rest of the tree still resolves.
var pyMissing sync.Map

var pySpecToken = regexp.MustCompile(`^\s*(===|~=|==|!=|<=|>=|<|>)?\s*[A-Za-z0-9.*+!_-]+\s*$`)

// pySpecValid: every comma-separated clause is an operator and a version ("1.2" alone is an exact pin). A
// requirements line like "pip install numpy==1.26" is not a requirement at all.
func pySpecValid(spec string) bool {
	if strings.TrimSpace(spec) == "" {
		return true
	}
	for _, c := range strings.Split(spec, ",") {
		if !pySpecToken.MatchString(c) {
			return false
		}
	}
	return true
}

func pyUncheckable(name, spec string) bool {
	_, missing := pyMissing.Load(normName("pypi", name))
	return missing || !pySpecValid(spec)
}

var pep440 = regexp.MustCompile(`(?i)^v?(\d+(?:\.\d+)*)(?:[-_.]?(a|alpha|b|beta|c|rc|pre|preview)[-_.]?(\d*))?(?:[-_.]?(post|rev|r)[-_.]?(\d*))?(?:[-_.]?(dev)[-_.]?(\d*))?`)

// pyCompare orders PEP 440 versions: release, then dev < a < b < rc < final < post.
func pyCompare(x, y string) int {
	px, py := pep440.FindStringSubmatch(x), pep440.FindStringSubmatch(y)
	if px == nil || py == nil {
		return compareVersions(x, y)
	}
	if c := compareVersions(px[1], py[1]); c != 0 {
		return c
	}
	rank := func(m []string) (int, int) {
		n := func(s string) int {
			v := 0
			for _, ch := range s {
				v = v*10 + int(ch-'0')
			}
			return v
		}
		switch {
		case m[2] != "":
			r := map[string]int{"a": 1, "alpha": 1, "b": 2, "beta": 2, "c": 3, "rc": 3, "pre": 3, "preview": 3}[strings.ToLower(m[2])]
			return r, n(m[3])
		case m[4] != "":
			return 5, n(m[5])
		case m[6] != "":
			return 0, n(m[7])
		}
		return 4, 0
	}
	rx, nx := rank(px)
	ry, ny := rank(py)
	if rx != ry {
		return rx - ry
	}
	return nx - ny
}
