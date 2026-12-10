package main

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
)

type goMod struct {
	Module    string
	Go        string
	GoLine    int // line of the go directive, for citations
	Toolchain string
	Requires  []goRequire
	Replaces  map[string]string // module → replacement (path or module)
	Godebug   []goSetting       // godebug lines (go.mod and go.work), in file order
	Uses      []string          // go.work: the module directories its use directives list, as written
}

// goSetting is one GODEBUG key=value, with where it was set.
type goSetting struct {
	Key, Value string
	Line       int
}

type goRequire struct {
	Path, Version string
	Indirect      bool
}

func readGoMod(file string) (*goMod, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gm := &goMod{Replaces: map[string]string{}}
	block := ""
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		n++
		raw := sc.Text()
		indirect := strings.Contains(raw, "// indirect")
		line := strings.TrimSpace(raw)
		if i := strings.Index(line, "//"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		if block != "" {
			if line == ")" {
				block = ""
				continue
			}
			gm.directive(block, line, indirect, n)
			continue
		}
		verb, rest, _ := strings.Cut(line, " ")
		rest = strings.TrimSpace(rest)
		if rest == "(" {
			block = verb
			continue
		}
		switch verb {
		case "module":
			gm.Module = strings.Trim(rest, `"`)
		case "go":
			gm.Go, gm.GoLine = rest, n
		case "toolchain":
			gm.Toolchain = rest
		default:
			gm.directive(verb, rest, indirect, n)
		}
	}
	return gm, sc.Err()
}

func (gm *goMod) directive(verb, line string, indirect bool, n int) {
	f := strings.Fields(line)
	switch verb {
	case "use":
		if len(f) >= 1 {
			gm.Uses = append(gm.Uses, strings.Trim(f[0], `"`))
		}
	case "godebug":
		if k, v, ok := strings.Cut(strings.ReplaceAll(line, " ", ""), "="); ok {
			gm.Godebug = append(gm.Godebug, goSetting{Key: k, Value: v, Line: n})
		}
	case "require":
		if len(f) >= 2 {
			gm.Requires = append(gm.Requires, goRequire{Path: f[0], Version: f[1], Indirect: indirect})
		}
	case "replace":
		left, right, ok := strings.Cut(line, "=>")
		if !ok {
			return
		}
		lf, rf := strings.Fields(left), strings.Fields(right)
		if len(lf) > 0 && len(rf) > 0 {
			gm.Replaces[lf[0]] = rf[0]
		}
	}
}

func isLocalGoPath(p string) bool {
	return strings.HasPrefix(p, "./") || strings.HasPrefix(p, "../") || filepath.IsAbs(p)
}

func (s *Scanner) parseGoMod(dir string) {
	file := filepath.Join(dir, "go.mod")
	gm, err := readGoMod(file)
	if err != nil {
		s.Warn("could not read " + s.rel(file) + ": " + err.Error())
		return
	}
	man := s.rel(file)
	if dir != s.Root && gm.Module != "" {
		s.add(Dep{Ecosystem: "go", Name: gm.Module, Visibility: "private", PrivateReason: "local Go module",
			Manifest: man, SourceDir: dir})
	}
	// The standard library's TLS defaults follow the go line of the module that builds the program, so go-stdlib is
	// added once every module and main package is known (finishGoTLS, gotls.go).
	s.goModules = append(s.goModules, goModuleInfo{dir: dir, rel: man, gm: gm})
	for _, r := range gm.Requires {
		d := Dep{Ecosystem: "go", Name: r.Path, Version: r.Version, exact: true, Direct: !r.Indirect, Manifest: man}
		if priv, why := goModulePrivacy(r.Path); priv {
			d.Visibility, d.PrivateReason = "private", why
		}
		if rep, ok := gm.Replaces[r.Path]; ok && isLocalGoPath(rep) {
			d.Visibility, d.PrivateReason = "private", "replaced by local path "+rep
			p := rep
			if !filepath.IsAbs(p) {
				p = filepath.Join(dir, p)
			}
			if isDir(p) {
				d.SourceDir = p
			}
		}
		if d.SourceDir == "" {
			if p := filepath.Join(dir, "vendor", filepath.FromSlash(r.Path)); isDir(p) {
				d.SourceDir = p
			}
		}
		s.add(d)
	}
}
