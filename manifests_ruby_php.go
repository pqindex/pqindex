package main

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// ---- RubyGems: Gemfile.lock ----

var gemSpec = regexp.MustCompile(`^    ([A-Za-z0-9._-]+) \(([^)]+)\)$`)
var gemDirect = regexp.MustCompile(`^  ([A-Za-z0-9._-]+)(!)?`)

func (s *Scanner) parseGemfileLock(dir string) {
	file := filepath.Join(dir, "Gemfile.lock")
	f, err := os.Open(file)
	if err != nil {
		return
	}
	defer f.Close()
	man := s.rel(file)
	section, remote := "", ""
	var added []*Dep
	direct := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if line != "" && line[0] != ' ' {
			section, remote = strings.TrimSpace(line), ""
			continue
		}
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "remote:") {
			remote = strings.TrimSpace(strings.TrimPrefix(t, "remote:"))
			continue
		}
		if section == "DEPENDENCIES" {
			if m := gemDirect.FindStringSubmatch(line); m != nil {
				direct[strings.ToLower(m[1])] = true
			}
			continue
		}
		m := gemSpec.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		d := Dep{Ecosystem: "rubygems", Name: m[1], Version: m[2], exact: true, Manifest: man}
		switch section {
		case "GIT":
			d.Visibility, d.PrivateReason = "private", "git dependency "+originOf(remote)
		case "PATH":
			d.Visibility, d.PrivateReason = "private", "local path "+remote
			if p := filepath.Join(dir, remote); isDir(p) {
				d.SourceDir = p
			}
		case "GEM":
			if h := hostOf(remote); h != "" && h != "rubygems.org" && h != "gem.coop" {
				d.Visibility, d.PrivateReason = "private", "gem source "+originOf(remote)
			}
		}
		if x := s.add(d); x != nil {
			added = append(added, x)
		}
	}
	for _, d := range added {
		if direct[d.Name] {
			d.Direct = true
		}
	}
}

// ---- Packagist: composer.json + composer.lock ----

type composerJSON struct {
	Name         string            `json:"name"`
	Version      string            `json:"version"`
	Require      map[string]string `json:"require"`
	RequireDev   map[string]string `json:"require-dev"`
	Repositories json.RawMessage   `json:"repositories"`
}

type composerRepo struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

func readComposer(file string) (*composerJSON, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var c composerJSON
	return &c, json.Unmarshal(b, &c)
}

func composerName(file string) (string, string) {
	c, err := readComposer(file)
	if err != nil {
		return "", ""
	}
	return c.Name, c.Version
}

func composerRepos(raw json.RawMessage) []composerRepo {
	var list []composerRepo
	if json.Unmarshal(raw, &list) == nil {
		return list
	}
	var m map[string]composerRepo
	if json.Unmarshal(raw, &m) == nil {
		for _, r := range m {
			list = append(list, r)
		}
	}
	return list
}

func isPlatformPackage(name string) bool {
	n := strings.ToLower(name)
	return n == "php" || strings.HasPrefix(n, "ext-") || strings.HasPrefix(n, "lib-") || n == "composer-plugin-api" || n == "composer-runtime-api"
}

var publicComposerHosts = map[string]bool{"github.com": true, "api.github.com": true, "codeload.github.com": true,
	"gitlab.com": true, "bitbucket.org": true, "repo.packagist.org": true, "packagist.org": true}

func (s *Scanner) parseComposer(dir string, hasLock bool) {
	file := filepath.Join(dir, "composer.json")
	c, err := readComposer(file)
	if err != nil {
		s.Warn("could not read " + s.rel(file) + ": " + err.Error())
		return
	}
	man := s.rel(file)
	if dir != s.Root && c.Name != "" {
		s.add(Dep{Ecosystem: "packagist", Name: c.Name, Version: c.Version, Visibility: "private",
			PrivateReason: "local Composer package", Manifest: man, SourceDir: dir})
	}
	repos := composerRepos(c.Repositories)
	privateURLs := map[string]string{}
	for _, r := range repos {
		if r.Type == "vcs" || r.Type == "git" || r.Type == "path" || r.Type == "composer" && hostOf(r.URL) != "repo.packagist.org" {
			privateURLs[strings.TrimSuffix(r.URL, ".git")] = r.Type
		}
	}
	vendorDir := func(name string) string {
		if p := filepath.Join(dir, "vendor", filepath.FromSlash(name)); isDir(p) {
			return p
		}
		return ""
	}
	for _, m := range []map[string]string{c.Require, c.RequireDev} {
		for name, v := range m {
			if isPlatformPackage(name) {
				continue
			}
			s.add(Dep{Ecosystem: "packagist", Name: name, Version: v, Direct: true, Manifest: man, SourceDir: vendorDir(name)})
		}
	}
	if !hasLock {
		return
	}
	lockFile := filepath.Join(dir, "composer.lock")
	b, err := os.ReadFile(lockFile)
	if err != nil {
		return
	}
	type src struct{ Type, URL string }
	var lock struct {
		Packages, PackagesDev []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Source  src    `json:"source"`
			Dist    src    `json:"dist"`
		}
	}
	if err := json.Unmarshal(b, &lock); err != nil {
		s.Warn("could not read " + s.rel(lockFile) + ": " + err.Error())
		return
	}
	for _, p := range append(lock.Packages, lock.PackagesDev...) {
		d := Dep{Ecosystem: "packagist", Name: p.Name, Version: p.Version, exact: true, Manifest: s.rel(lockFile),
			SourceDir: vendorDir(p.Name)}
		u := p.Source.URL
		if u == "" {
			u = p.Dist.URL
		}
		switch {
		case p.Dist.Type == "path" || p.Source.Type == "path":
			d.Visibility, d.PrivateReason = "private", "local path package"
		case privateURLs[strings.TrimSuffix(u, ".git")] != "":
			d.Visibility, d.PrivateReason = "private", privateURLs[strings.TrimSuffix(u, ".git")]+" repository "+originOf(u)
		case u != "" && hostOf(u) != "" && !publicComposerHosts[hostOf(u)]:
			d.Visibility, d.PrivateReason = "private", "from "+originOf(u)
		}
		s.add(d)
	}
}
