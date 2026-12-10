package main

import (
	"path/filepath"
	"strings"
)

func cargoPackageName(file string) (string, string) {
	tables, err := readTOML(file)
	if err != nil {
		return "", ""
	}
	for _, t := range tables {
		if t.Name == "package" {
			return tomlString(t.KV["name"]), tomlString(t.KV["version"])
		}
	}
	return "", ""
}

func isCratesIOSource(src string) bool {
	return strings.Contains(src, "github.com/rust-lang/crates.io-index") || strings.Contains(src, "index.crates.io")
}

func (s *Scanner) parseCargo(dir string, hasLock bool) {
	file := filepath.Join(dir, "Cargo.toml")
	tables, err := readTOML(file)
	if err != nil {
		return
	}
	man := s.rel(file)
	if dir != s.Root {
		if n, v := cargoPackageName(file); n != "" {
			s.add(Dep{Ecosystem: "cargo", Name: n, Version: v, exact: true, Visibility: "private",
				PrivateReason: "local crate", Manifest: man, SourceDir: dir})
		}
	}
	addSpec := func(name string, spec map[string]string, version string) {
		d := Dep{Ecosystem: "cargo", Name: name, Version: version, Direct: true, Manifest: man}
		if spec != nil {
			if spec["package"] != "" {
				d.Name = spec["package"]
			}
			d.Version = spec["version"]
			switch {
			case spec["path"] != "":
				d.Visibility, d.PrivateReason = "private", "path dependency "+spec["path"]
				if p := filepath.Join(dir, spec["path"]); isDir(p) {
					d.SourceDir = p
				}
			case spec["git"] != "":
				d.Visibility, d.PrivateReason = "private", "git dependency "+originOf(spec["git"])
			case spec["registry"] != "" && spec["registry"] != "crates-io":
				d.Visibility, d.PrivateReason = "private", "registry "+spec["registry"]
			}
		}
		s.add(d)
	}
	for _, t := range tables {
		if strings.HasSuffix(t.Name, "dependencies") {
			for _, name := range t.Keys {
				raw := t.KV[name]
				if spec := tomlInline(raw); spec != nil {
					addSpec(name, spec, "")
				} else if strings.Contains(name, ".") { // dotted key such as foo.workspace = true
					continue
				} else {
					addSpec(name, nil, tomlString(raw))
				}
			}
			continue
		}
		// [dependencies.foo] table form
		for _, sect := range []string{"dependencies.", "dev-dependencies.", "build-dependencies.", "workspace.dependencies."} {
			if i := strings.Index(t.Name, sect); i >= 0 && (i == 0 || t.Name[i-1] == '.') {
				spec := map[string]string{}
				for k, v := range t.KV {
					spec[k] = tomlString(v)
				}
				addSpec(t.Name[i+len(sect):], spec, "")
				break
			}
		}
	}
	if !hasLock {
		return
	}
	lockFile := filepath.Join(dir, "Cargo.lock")
	lt, err := readTOML(lockFile)
	if err != nil {
		return
	}
	for _, t := range lt {
		if t.Name != "package" {
			continue
		}
		src := tomlString(t.KV["source"])
		d := Dep{Ecosystem: "cargo", Name: tomlString(t.KV["name"]), Version: tomlString(t.KV["version"]),
			exact: true, Manifest: s.rel(lockFile)}
		switch {
		case src == "":
			d.Visibility, d.PrivateReason = "private", "local crate"
		case strings.HasPrefix(src, "git+"):
			d.Visibility, d.PrivateReason = "private", "git dependency "+originOf(strings.SplitN(src, "#", 2)[0])
		case !isCratesIOSource(src):
			d.Visibility, d.PrivateReason = "private", "registry "+originOf(strings.TrimPrefix(strings.TrimPrefix(src, "registry+"), "sparse+"))
		}
		s.add(d)
	}
}
