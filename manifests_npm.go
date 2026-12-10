package main

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

type packageJSON struct {
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
}

func readPackageJSON(file string) (*packageJSON, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var p packageJSON
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

type npmrc struct {
	registry string
	scopes   map[string]string // "@acme" → URL
}

func readNpmrc(file string, into *npmrc) {
	f, err := os.Open(file)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch {
		case k == "registry":
			into.registry = v
		case strings.HasPrefix(k, "@") && strings.HasSuffix(k, ":registry"):
			into.scopes[strings.TrimSuffix(k, ":registry")] = v
		}
	}
}

// npmSpecPrivacy flags dependency specs that never come from the public registry.
func npmSpecPrivacy(spec string) (bool, string) {
	for _, p := range []string{"git+", "git:", "github:", "gitlab:", "bitbucket:"} {
		if strings.HasPrefix(spec, p) {
			return true, "git dependency " + spec
		}
	}
	switch {
	case strings.HasPrefix(spec, "file:"), strings.HasPrefix(spec, "link:"):
		return true, "local path dependency " + spec
	case strings.HasPrefix(spec, "workspace:"):
		return true, "local workspace package"
	case strings.HasPrefix(spec, "http://"), strings.HasPrefix(spec, "https://"):
		if !isPublicNpmHost(hostOf(spec)) {
			return true, "tarball from " + originOf(spec)
		}
	}
	return false, ""
}

type lockEntry struct {
	Name     string `json:"name"`
	Version  string `json:"version"`
	Resolved string `json:"resolved"`
	Link     bool   `json:"link"`
	Dev      bool   `json:"dev"`
}

func (s *Scanner) parseNpm(dir string, hasLock bool) {
	pjFile := filepath.Join(dir, "package.json")
	pj, err := readPackageJSON(pjFile)
	if err != nil {
		s.Warn("could not read " + s.rel(pjFile) + ": " + err.Error())
		return
	}
	rc := &npmrc{scopes: map[string]string{}}
	readNpmrc(filepath.Join(s.Root, ".npmrc"), rc)
	if dir != s.Root {
		readNpmrc(filepath.Join(dir, ".npmrc"), rc)
		if pj.Name != "" { // a workspace / sub-package of this repo
			s.add(Dep{Ecosystem: "npm", Name: pj.Name, Version: pj.Version, exact: true, Visibility: "private",
				PrivateReason: "local workspace package", Manifest: s.rel(pjFile), SourceDir: dir})
		}
	}
	scopeHosts := map[string]bool{}
	for _, reg := range rc.scopes {
		scopeHosts[hostOf(reg)] = true
	}
	var touched []*Dep
	resolved := map[*Dep]bool{}
	direct := map[string]bool{}
	for i, m := range []map[string]string{pj.Dependencies, pj.DevDependencies, pj.OptionalDependencies} {
		for name, spec := range m {
			direct[name] = true
			d := Dep{Ecosystem: "npm", Name: name, Version: spec, Direct: true, Manifest: s.rel(pjFile), Dev: i == 1}
			if priv, why := npmSpecPrivacy(spec); priv {
				d.Visibility, d.PrivateReason = "private", why
				if strings.HasPrefix(spec, "file:") || strings.HasPrefix(spec, "link:") {
					p := spec[5:]
					if !filepath.IsAbs(p) {
						p = filepath.Join(dir, p)
					}
					if isDir(p) {
						d.SourceDir = p
					}
				}
			}
			if d.SourceDir == "" {
				if p := filepath.Join(dir, "node_modules", name); isDir(p) {
					d.SourceDir = p
				}
			}
			if x := s.add(d); x != nil {
				touched = append(touched, x)
			}
		}
	}

	if hasLock {
		lockFile := filepath.Join(dir, "package-lock.json")
		b, err := os.ReadFile(lockFile)
		var lock struct {
			Packages map[string]lockEntry `json:"packages"`
		}
		if err == nil {
			err = json.Unmarshal(b, &lock)
		}
		if err != nil {
			s.Warn("could not read " + s.rel(lockFile) + ": " + err.Error())
		}
		for key, e := range lock.Packages {
			if key == "" {
				continue
			}
			i := strings.LastIndex(key, "node_modules/")
			if i < 0 {
				continue // a workspace directory entry; its package.json is parsed on its own
			}
			name := e.Name
			if name == "" {
				name = key[i+len("node_modules/"):]
			}
			d := Dep{Ecosystem: "npm", Name: name, Version: e.Version, exact: e.Version != "",
				Direct: direct[name] && i == 0, Manifest: s.rel(lockFile), Dev: e.Dev}
			switch {
			case e.Link:
				d.Visibility, d.PrivateReason = "private", "linked workspace package"
			case strings.HasPrefix(e.Resolved, "file:"):
				d.Visibility, d.PrivateReason = "private", "local path "+e.Resolved
			case strings.HasPrefix(e.Resolved, "git"):
				d.Visibility, d.PrivateReason = "private", "git dependency "+e.Resolved
			case strings.HasPrefix(e.Resolved, "http"):
				// A non-public host is a private registry or a corporate mirror of npmjs. Scoped
				// packages, and hosts a scope maps to, count as private; unscoped packages from any
				// other host are taken to be mirrored public packages (override with --private).
				if h := hostOf(e.Resolved); !isPublicNpmHost(h) && (strings.HasPrefix(name, "@") || scopeHosts[h]) {
					d.Visibility, d.PrivateReason = "private", "resolved from "+originOf(e.Resolved)
				}
			}
			if p := filepath.Join(dir, filepath.FromSlash(key)); isDir(p) {
				d.SourceDir = p
			}
			if x := s.add(d); x != nil {
				touched = append(touched, x)
				if e.Resolved != "" || e.Link {
					resolved[x] = true
				}
			}
		}
	}

	// Without a resolved URL, fall back to the .npmrc registry configuration.
	for _, d := range touched {
		if d.Visibility == "private" || resolved[d] {
			continue
		}
		if strings.HasPrefix(d.Name, "@") {
			scope := strings.SplitN(d.Name, "/", 2)[0]
			if reg, ok := rc.scopes[scope]; ok && !isPublicNpmHost(hostOf(reg)) {
				s.markPrivate(d, "scope "+scope+" uses registry "+reg)
				continue
			}
		}
		// A default `registry=` alone is usually a mirror of npmjs; it does not make packages private.
	}
}
