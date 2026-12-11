package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Dependency trees for manifests without a lockfile (pip requirements, pyproject, Maven, Gradle), resolved from the
// public registries' own metadata: PyPI's JSON API and Maven Central's POMs. Off unless --resolve is given, because
// it sends public package names to those registries (never private ones, never code). The result approximates what the
// package manager would install: newest versions that satisfy each range for pip; nearest-wins for Maven.

const (
	resolveMaxPackages = 2000
	resolveMaxDepth    = 12
)

const registryMaxBytes = 200 << 20

var registryClient = &http.Client{Timeout: 30 * time.Second}

// Registry addresses (tests point them at local servers).
var (
	pypiBase  = "https://pypi.org/pypi/"
	mavenBase = "https://repo1.maven.org/maven2/"
)

// fetchCached GETs a registry URL. Immutable documents (a released version's metadata) are cached on disk for good;
// mutable ones (a package's version list) for a day. header is optional name, value pairs sent with the request
// (npm's abbreviated-metadata Accept); they are part of the cache key.
func fetchCached(url string, immutable bool, header ...string) ([]byte, error) {
	var file string
	if d := cacheDir(); d != "" {
		key := url
		if len(header) > 0 {
			key += "\x00" + strings.Join(header, "\x00")
		}
		h := sha256.Sum256([]byte(key))
		file = filepath.Join(d, "registry", hex.EncodeToString(h[:2]), hex.EncodeToString(h[:]))
		if st, err := os.Stat(file); err == nil && (immutable || time.Since(st.ModTime()) < 24*time.Hour) {
			// Exactly 20 MB: cut off by scanners before 0.1.202612080334 (their size cap); fetch it again.
			if b, err := os.ReadFile(file); err == nil && len(b) != 20<<20 {
				return b, nil
			}
		}
	}
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "pqindex/"+version)
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	var resp *http.Response
	for attempt := 0; attempt < 3; attempt++ {
		resp, err = registryClient.Do(req)
		if err == nil && resp.StatusCode < 500 && resp.StatusCode != 429 {
			break
		}
		if _, once := noRetry429.Load(url); err == nil && resp.StatusCode == 429 && once {
			break // the caller has another repository to try (mvnGet)
		}
		if err == nil {
			resp.Body.Close()
		}
		time.Sleep(time.Duration(attempt+1) * 2 * time.Second)
	}
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	// Registry documents of the most-published packages run past 25 MB (npm's next); a cut-off body is an error, never
	// cached (a truncated document would read as a package with no versions).
	b, err := io.ReadAll(io.LimitReader(resp.Body, registryMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > registryMaxBytes {
		return nil, fmt.Errorf("%s: larger than %d MB", url, registryMaxBytes>>20)
	}
	if file != "" {
		// The cache is this user's own: nobody else on the machine needs to read or plant entries in it.
		os.MkdirAll(filepath.Dir(file), 0o700)
		tmp := file + ".tmp"
		if os.WriteFile(tmp, b, 0o600) == nil {
			os.Rename(tmp, file)
		}
	}
	return b, nil
}

// resolveDebug explains why a tree could not be resolved (PQINDEX_RESOLVE_DEBUG=1, on stderr).
func resolveDebug(eco, why, name, version, manifest string) {
	if os.Getenv("PQINDEX_RESOLVE_DEBUG") != "" {
		fmt.Fprintf(os.Stderr, "resolve %s: %s: %s %q %s\n", eco, why, name, version, manifest)
	}
}

// resolveUnlocked fills in the transitive dependencies of ecosystems that have a manifest without a lockfile.
func (s *Scanner) resolveUnlocked() {
	for _, eco := range []string{"pypi", "maven", "nuget", "npm", "cargo", "packagist", "pub", "swiftpm", "cocoapods"} {
		c := s.coverage.Ecosystems[eco]
		if c == nil || c.Locked >= c.Manifests {
			continue
		}
		var directs []*Dep
		for _, k := range s.order {
			d := s.deps[k]
			if d.Ecosystem == eco && d.Direct && d.Visibility == "public" {
				// By default only names the public catalogue already lists go to a registry: a company's own package
				// that isn't marked private (no --private, no private registry in the config) is never revealed.
				// What those packages depend on comes from public metadata, so it is public too.
				if !s.Resolve && s.Catalog.Lookup(eco, d.Name) == nil {
					c.NotLookedUp++
					continue
				}
				directs = append(directs, d)
			}
		}
		var ok bool
		switch eco {
		case "pypi":
			ok = s.resolvePyPI(directs)
		case "maven":
			ok = s.resolveMaven(directs)
		case "nuget":
			ok = s.resolveNuGet(directs)
		default:
			_, ok = s.resolveMore(eco, directs)
		}
		if ok && c.NotLookedUp == 0 {
			c.Resolved = c.Manifests - c.Locked
		}
	}
}
