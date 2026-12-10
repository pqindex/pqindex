package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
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

// defaultCatalogURL is the last resort after --catalog-url, PQINDEX_CATALOG_URL and the installer's config file.
// A build can point it elsewhere (-X main.defaultCatalogURL=...); empty means built-in only.
var defaultCatalogURL = "https://pqindex.dev/catalog.json"

// catalogOpts says where the catalogue may come from. The order: --catalog FILE, then the network (with a cached
// copy for when it can't be reached), then the copy built into the binary.
type catalogOpts struct {
	File    string
	URL     string // --catalog-url; else PQINDEX_CATALOG_URL; else the installer's config; else defaultCatalogURL
	Offline bool
}

func (o catalogOpts) url() string {
	if o.URL != "" {
		return o.URL
	}
	if u := strings.TrimSpace(os.Getenv("PQINDEX_CATALOG_URL")); u != "" {
		return u
	}
	if u := configCatalogURL(); u != "" {
		return u
	}
	return defaultCatalogURL
}

// configCatalogURL reads {"catalog_url": ...} from <user config dir>/pqindex/config.json, which install.sh and
// install.ps1 write with the address they were downloaded from, so the scanner asks the same site.
func configCatalogURL() string {
	d, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	b, err := os.ReadFile(filepath.Join(d, "pqindex", "config.json"))
	if err != nil {
		return ""
	}
	var c struct {
		CatalogURL string `json:"catalog_url"`
	}
	json.Unmarshal(b, &c)
	return strings.TrimSpace(c.CatalogURL)
}

// cacheDir holds the last fetched catalogue. PQINDEX_CACHE_DIR overrides the platform's cache folder.
func cacheDir() string {
	if d := os.Getenv("PQINDEX_CACHE_DIR"); d != "" {
		return d
	}
	if d, err := os.UserCacheDir(); err == nil {
		return filepath.Join(d, "pqindex")
	}
	return ""
}

type cacheMeta struct {
	URL       string    `json:"url"`
	ETag      string    `json:"etag"`
	FetchedAt time.Time `json:"fetched_at"`
}

func readCache(dir string) (*Catalog, *cacheMeta) {
	if dir == "" {
		return nil, nil
	}
	b, err := os.ReadFile(filepath.Join(dir, "catalog.json"))
	if err != nil {
		return nil, nil
	}
	var m cacheMeta
	if mb, err := os.ReadFile(filepath.Join(dir, "catalog.meta.json")); err == nil {
		json.Unmarshal(mb, &m)
	}
	c, err := parseCatalog(b)
	if err != nil || len(c.Packages) == 0 {
		return nil, nil
	}
	return c, &m
}

func writeCache(dir string, body []byte, m cacheMeta) {
	if dir == "" || os.MkdirAll(dir, 0o755) != nil {
		return
	}
	for name, data := range map[string][]byte{"catalog.json": body, "catalog.meta.json": mustJSON(m)} {
		tmp := filepath.Join(dir, name+".tmp")
		if os.WriteFile(tmp, data, 0o644) == nil {
			os.Rename(tmp, filepath.Join(dir, name))
		}
	}
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

// loadCatalog returns the catalogue and records where it came from in c.Source, for the summary line.
func loadCatalog(o catalogOpts, warn func(string)) (*Catalog, error) {
	if o.File != "" {
		b, err := os.ReadFile(o.File)
		if err != nil {
			return nil, err
		}
		c, err := parseCatalog(b)
		if err == nil {
			c.Source = "file " + o.File
		}
		return c, err
	}
	dir := cacheDir()
	cached, meta := readCache(dir)
	builtIn := func() (*Catalog, error) {
		c, err := parseCatalog(embeddedCatalog)
		if err == nil {
			c.Source, c.BuiltIn = "built-in", true
		}
		return c, err
	}
	fromCache := func(why string) *Catalog {
		cached.Source = fmt.Sprintf("saved copy from %s%s", meta.FetchedAt.Local().Format("2 Jan 2006"), why)
		return cached
	}
	url := o.url()
	if o.Offline || url == "" {
		if cached != nil {
			return fromCache(""), nil
		}
		return builtIn()
	}
	etag := ""
	if cached != nil && meta.URL == url {
		etag = meta.ETag
	}
	body, newTag, err := fetchCatalog(url, etag)
	if err == nil && body == nil { // 304: the saved copy is current
		meta.FetchedAt = time.Now().UTC()
		writeCache(dir, mustReadCache(dir), *meta)
		cached.Source = "up to date with " + siteOf(url)
		return cached, nil
	}
	if err == nil {
		c, perr := parseCatalog(body)
		if perr == nil && len(c.Packages) > 0 {
			writeCache(dir, body, cacheMeta{URL: url, ETag: newTag, FetchedAt: time.Now().UTC()})
			c.Source = "fetched from " + siteOf(url)
			return c, nil
		}
		if perr == nil {
			perr = fmt.Errorf("no packages in it")
		}
		err = perr
	}
	if cached != nil {
		warn(fmt.Sprintf("could not fetch the catalogue from %s (%v); using the saved copy", siteOf(url), err))
		return fromCache(", could not reach " + siteOf(url)), nil
	}
	warn(fmt.Sprintf("could not fetch the catalogue from %s (%v); using the smaller built-in copy", siteOf(url), err))
	return builtIn()
}

func mustReadCache(dir string) []byte {
	b, _ := os.ReadFile(filepath.Join(dir, "catalog.json"))
	return b
}

func siteOf(u string) string {
	if p, err := neturl.Parse(u); err == nil && p.Host != "" {
		return p.Host
	}
	return u
}

// fetchCatalog does a conditional GET. A nil body with a nil error means 304 Not Modified.
// Go's transport asks for gzip and unpacks it, so the 11 MB catalogue travels as about a tenth of that.
func fetchCatalog(url, etag string) ([]byte, string, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("User-Agent", "pqindex/"+version)
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	noteLatest(resp.Header)
	if resp.StatusCode == http.StatusNotModified && etag != "" {
		return nil, etag, nil
	}
	if resp.StatusCode != 200 {
		return nil, "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	return b, resp.Header.Get("ETag"), err
}
