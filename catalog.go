package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

//go:embed catalog.json
var embeddedCatalog []byte

// CatalogEntry is one package in data/catalog.json (see docs/contracts.md §1).
type CatalogEntry struct {
	Ecosystem  string   `json:"ecosystem"`
	Name       string   `json:"name"`
	Summary    string   `json:"summary"`
	Status     string   `json:"status"`
	Algorithms []string `json:"algorithms"`
	Usage      []string `json:"usage"`
	PQSince    *string  `json:"pq_since"`
	TLS        bool     `json:"tls,omitempty"` // its code makes TLS connections: its key exchange follows the runtime
	PQPath     string   `json:"pq_path"`
	Confidence string   `json:"confidence"`
	// Targets: releases with a stated meaning (a CVE fix, post-quantum capable, on by default), when they differ.
	Targets []CatalogTarget `json:"targets,omitempty"`
}

type Catalog struct {
	Version  string         `json:"version"`
	Packages []CatalogEntry `json:"packages"`
	index    map[string]*CatalogEntry
	Source   string `json:"-"` // where this copy came from, for the summary line
	BuiltIn  bool   `json:"-"` // the small copy inside the binary: runtime version rules only
}

func catalogKey(eco, name string) string { return eco + "\x00" + normName(eco, name) }

var pep503 = regexp.MustCompile(`[-_.]+`)
var goMajor = regexp.MustCompile(`/v[0-9]+$`)

// normName applies the contract's per-ecosystem name normalisation.
func normName(eco, name string) string {
	name = strings.TrimSpace(name)
	switch eco {
	case "pypi":
		return pep503.ReplaceAllString(strings.ToLower(name), "-")
	case "cargo", "rubygems", "packagist", "nuget", "pub", "hex", "conan", "vcpkg":
		return strings.ToLower(name)
	default: // npm, go, maven, system: as written
		return name
	}
}

func parseCatalog(b []byte) (*Catalog, error) {
	var c Catalog
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("catalogue: %w", err)
	}
	c.index = map[string]*CatalogEntry{}
	for i := range c.Packages {
		e := &c.Packages[i]
		c.index[catalogKey(e.Ecosystem, e.Name)] = e
	}
	// The go-stdlib rule is built into the scanner; keep it working with a catalogue that lacks it.
	if _, ok := c.index[catalogKey("go", "go-stdlib")]; !ok {
		since := "1.24"
		c.Packages = append(c.Packages, CatalogEntry{Ecosystem: "go", Name: "go-stdlib",
			Summary: "Go standard library crypto/tls", Status: "partial",
			Algorithms: []string{"RSA", "ECDSA", "ECDH"}, PQSince: &since, Confidence: "verified"})
		e := &c.Packages[len(c.Packages)-1]
		c.index[catalogKey("go", "go-stdlib")] = e
	}
	return &c, nil
}

// Lookup finds a catalogue entry; Go module paths also match without a /vN suffix.
func (c *Catalog) Lookup(eco, name string) *CatalogEntry {
	if e, ok := c.index[catalogKey(eco, name)]; ok {
		return e
	}
	if eco == "go" && goMajor.MatchString(name) {
		if e, ok := c.index[catalogKey(eco, goMajor.ReplaceAllString(name, ""))]; ok {
			return e
		}
	}
	return nil
}

// The scanner carries only the rules it needs locally: runtimes (Go, Node.js, the JDK, OpenSSL) and their TLS
// defaults, built in. It never downloads the package catalogue; a package's status comes from comparing the public
// package list with pqindex.dev (compare.go), when the person chooses to.

// loadCatalog returns the built-in rules, or a catalogue file (for tests), and records which in c.Source.
func loadCatalog(file string) (*Catalog, error) {
	b, source := embeddedCatalog, "built-in runtime rules"
	if file != "" {
		var err error
		if b, err = os.ReadFile(file); err != nil {
			return nil, err
		}
		source = "file " + file
	}
	c, err := parseCatalog(b)
	if err == nil {
		c.Source, c.BuiltIn = source, file == ""
	}
	return c, err
}

// cacheDir holds the registry lookups the resolver saves between runs. PQINDEX_CACHE_DIR overrides the platform's
// cache folder.
func cacheDir() string {
	if d := os.Getenv("PQINDEX_CACHE_DIR"); d != "" {
		return d
	}
	if d, err := os.UserCacheDir(); err == nil {
		return filepath.Join(d, "pqindex")
	}
	return ""
}
