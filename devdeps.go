package main

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// markDevOnly marks direct dependencies that only tests, tools or packaging use, where the manifest can't say so:
//   - Go: go.mod has no test or tool section, so a direct requirement that no non-test .go file imports is dev-only.
//   - A published PyPI package: PKG-INFO / METADATA list what it installs; requirements files shipped in the sdist are
//     for its developers.
func (s *Scanner) markDevOnly() {
	if s.goImports != nil {
		for _, k := range s.order {
			d := s.deps[k]
			if d.Ecosystem != "go" || !d.Direct || d.Name == "go-stdlib" || d.Visibility != "public" {
				continue
			}
			used := false
			for imp := range s.goImports {
				if imp == d.Name || strings.HasPrefix(imp, d.Name+"/") {
					used = true
					break
				}
			}
			if !used {
				d.Dev = true
			}
		}
	}
	if s.pkgInfo != "" {
		for _, k := range s.order {
			d := s.deps[k]
			if d.Ecosystem == "pypi" && d.Direct && d.Manifest != s.pkgInfo && d.Manifest != "" && d.Visibility == "public" {
				d.Dev = true
			}
		}
	}
}

var goImportBlock = regexp.MustCompile(`(?s)\bimport\s*\(([^)]*)\)`)
var goImportOne = regexp.MustCompile(`\bimport\s+(?:[\w.]+\s+)?"([^"]+)"`)
var goQuoted = regexp.MustCompile(`"([^"]+)"`)

// collectGoImports records the import paths of the repo's non-test Go files (vendor, testdata and dot-folders skipped).
func (s *Scanner) collectGoImports() {
	s.goImports = map[string]bool{}
	filepath.WalkDir(s.Root, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if e.IsDir() {
			if p != s.Root && (skipDirs[e.Name()] || strings.HasPrefix(e.Name(), ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			if rel := s.rel(p); !nonProductPath(rel) {
				s.goTLS.unread = append(s.goTLS.unread, rel)
			}
			return nil
		}
		if rel := s.rel(p); !nonProductPath(rel) {
			s.goTLSFile(p, rel, b)
		}
		if i := bytes.Index(b, []byte("\nfunc ")); i > 0 {
			b = b[:i] // imports come before the first function
		}
		for _, m := range goImportBlock.FindAllSubmatch(b, -1) {
			for _, q := range goQuoted.FindAllSubmatch(m[1], -1) {
				s.goImports[string(q[1])] = true
			}
		}
		for _, m := range goImportOne.FindAllSubmatch(b, -1) {
			s.goImports[string(m[1])] = true
		}
		return nil
	})
}
