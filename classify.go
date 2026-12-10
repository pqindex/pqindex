package main

import (
	"path/filepath"
	"sort"
	"strings"
)

// Worst first: vulnerable > pq-optional (option exists, nothing on) > partial (one half on) > pq-ready > clean > unknown.
var statusRank = map[string]int{"unknown": 0, "none-found": 1, "follows-runtime": 1, "clean": 1, "pq-ready": 2, "partial": 3, "pq-optional": 4, "vulnerable": 5}

func worse(a, b string) string {
	if statusRank[b] > statusRank[a] {
		return b
	}
	return a
}

// catalogStatus applies a catalogue entry to a resolved version, including the pq_since rule.
func catalogStatus(e *CatalogEntry, version string) (status, reason string) {
	status = e.Status
	if status == "pq-default" { // catalogues before 2026-12-07 used pq-default for what is now partial
		status = "partial"
	}
	if e.PQSince != nil && *e.PQSince != "" && (status == "partial" || status == "pq-ready" || status == "pq-optional") && belowSince(version, *e.PQSince) {
		return "vulnerable", "below " + strings.ReplaceAll(*e.PQSince, " || ", " / ")
	}
	return status, ""
}

// worstCatalogStatus judges each version in use and returns the worst, with the version that decided it.
// With 3.10.1 and 4.17.21 in one repo and a threshold of 4.0, the repo still ships the classical one.
func worstCatalogStatus(e *CatalogEntry, versions []string) (status, reason, version string) {
	if len(versions) == 0 {
		status, reason = catalogStatus(e, "")
		return status, reason, ""
	}
	for i, v := range versions {
		st, r := catalogStatus(e, v)
		if i == 0 || statusRank[st] > statusRank[status] {
			status, reason, version = st, r, v
		}
	}
	if len(versions) > 1 && reason != "" {
		reason = version + " " + reason
	}
	return status, reason, version
}

type manifestRef struct{ eco, name, version string }

// localManifestDeps reads the dependency names declared by a package's own manifest(s) in its source directory.
func localManifestDeps(dir string) []manifestRef {
	var out []manifestRef
	if pj, err := readPackageJSON(filepath.Join(dir, "package.json")); err == nil {
		for _, m := range []map[string]string{pj.Dependencies, pj.OptionalDependencies} {
			for n, v := range m {
				out = append(out, manifestRef{"npm", n, v})
			}
		}
	}
	if gm, err := readGoMod(filepath.Join(dir, "go.mod")); err == nil {
		for _, r := range gm.Requires {
			out = append(out, manifestRef{"go", r.Path, r.Version})
		}
	}
	for _, req := range []string{"requirements.txt"} {
		if b, err := readLines(filepath.Join(dir, req)); err == nil {
			for _, l := range b {
				if n, v, _, _, _, ok := parseRequirement(l); ok {
					out = append(out, manifestRef{"pypi", n, v})
				}
			}
		}
	}
	if tables, err := readTOML(filepath.Join(dir, "pyproject.toml")); err == nil {
		for _, t := range tables {
			if t.Name == "project" {
				for _, req := range tomlArray(t.KV["dependencies"]) {
					if n, v, _, _, _, ok := parseRequirement(req); ok {
						out = append(out, manifestRef{"pypi", n, v})
					}
				}
			}
		}
	}
	if tables, err := readTOML(filepath.Join(dir, "Cargo.toml")); err == nil {
		for _, t := range tables {
			if t.Name == "dependencies" {
				for _, k := range t.Keys {
					out = append(out, manifestRef{"cargo", k, tomlString(t.KV[k])})
				}
			}
		}
	}
	if c, err := readComposer(filepath.Join(dir, "composer.json")); err == nil {
		for n, v := range c.Require {
			if !isPlatformPackage(n) {
				out = append(out, manifestRef{"packagist", n, v})
			}
		}
	}
	return out
}

// viaDeps returns the catalogued, quantum-vulnerable packages a private package's manifest depends on.
func (s *Scanner) viaDeps(dir string) []string {
	seen := map[string]bool{}
	var via []string
	for _, r := range localManifestDeps(dir) {
		e := s.Catalog.Lookup(r.eco, r.name)
		if e == nil {
			continue
		}
		if st, _ := catalogStatus(e, r.version); st == "vulnerable" && !seen[r.name] {
			seen[r.name] = true
			via = append(via, normName(r.eco, r.name))
		}
	}
	sort.Strings(via)
	return via
}

func (s *Scanner) classify() *Report {
	var pkgs []ReportPackage
	all := make([]*Dep, 0, len(s.order)+1)
	if s.self != nil {
		all = append(all, s.self)
	}
	for _, k := range s.order {
		all = append(all, s.deps[k])
	}
	for _, d := range all {
		rp := ReportPackage{Ecosystem: d.Ecosystem, Name: d.Name, Version: d.Version, Versions: multi(d.allVersions()), Direct: d.Direct, Dev: d.Dev,
			Visibility: d.Visibility, PrivateReason: d.PrivateReason, Manifest: d.Manifest,
			Status: "unknown", Source: "none", Algorithms: []string{}, Via: []string{}, Evidence: []Evidence{}}
		if d.Visibility == "public" {
			e := s.Catalog.Lookup(d.Ecosystem, d.Name)
			if e == nil && d.Name == "openssl" && (d.Ecosystem == "conan" || d.Ecosystem == "vcpkg") {
				e = s.Catalog.Lookup("system", "openssl") // a C/C++ build that bundles OpenSSL follows its version rule
			}
			if e != nil {
				rp.Status, rp.reason, rp.Version = worstCatalogStatus(e, d.allVersions())
				if rp.Version == "" {
					rp.Version = d.Version
				}
				// rustls only negotiates ML-KEM hybrids with the aws-lc-rs provider; on ring it is classical whatever
				// the version, so a range that admits a newer release changes nothing there.
				ring := d.Ecosystem == "cargo" && d.Name == "rustls" && s.deps["cargo\x00aws-lc-rs"] == nil
				if ring {
					rp.Status, rp.reason = "vulnerable", "ring provider (no aws-lc-rs): classical key exchange"
				}
				// Without a lockfile or an exact pin the version is the declared range: "below" holds only when the
				// range admits nothing at or past the threshold. Otherwise the build may already resolve a fixed one.
				if rp.Status == "vulnerable" && !ring && !d.exact && len(d.versions) == 0 && e.PQSince != nil {
					if rng, ok := rangeFor(d.Ecosystem, d.Version); ok {
						for _, since := range strings.Split(*e.PQSince, "||") {
							if since = strings.TrimSpace(since); since != "" && rangeAdmitsAtLeast(rng, since) {
								rp.Confirm = "unconfirmed"
								rp.ConfirmReason = "declared " + d.Version + " also allows " + since + " or later; no lockfile pins which version builds"
								break
							}
						}
					}
				}
				if d.Ecosystem == "go" && d.Name == "go-stdlib" {
					s.applyGoTLS(&rp)
				}
				rp.Source = "catalog"
				rp.Algorithms = append(rp.Algorithms, e.Algorithms...)
				if rp.reason == "" {
					rp.reason = "catalogue"
					if len(e.Algorithms) > 0 {
						rp.reason += ": " + strings.Join(e.Algorithms, ", ")
					}
				}
				if n := targetNotes(e, rp.Version); n != "" {
					rp.reason = strings.TrimPrefix(rp.reason+"; "+n, "; ")
					rp.Reason = rp.reason // shown: the release it misses is the reader's next step
				}
			} else if d.SourceDir != "" && !s.NoSource {
				s.applyScan(&rp, d)
			}
		} else {
			if d.SourceDir != "" && !s.NoSource {
				s.applyScan(&rp, d)
			}
			if d.SourceDir != "" {
				var via []string
				if d == s.self {
					via = s.selfVia()
				} else {
					via = s.viaDeps(d.SourceDir)
				}
				if len(via) > 0 {
					rp.Via = via
					// Its own post-quantum code plus a classical dependency (a hybrid) has both: PQ-AVAIL.
					if rp.Status == "pq-ready" || rp.Status == "partial" || rp.Status == "pq-optional" {
						rp.Status = "pq-optional"
					} else {
						rp.Status = worse(rp.Status, "vulnerable")
					}
					if rp.Source == "none" || len(rp.Evidence) == 0 {
						rp.Source = "via-dependency"
						rp.reason = "via " + strings.Join(via, ", ")
					}
				}
			}
			if rp.reason == "" {
				rp.reason = d.PrivateReason
			}
		}
		pkgs = append(pkgs, rp)
	}
	for _, rp := range s.runtimeRows(pkgs) {
		rp.Reason = rp.reason
		pkgs = append(pkgs, rp)
	}
	s.proveClean(pkgs)
	return buildReport(s, pkgs)
}

// proveClean applies the site's NO PKC rule: "nothing found" only becomes "no public-key crypto" when the absence is
// proven. Anything short of that is NONE FOUND, with the reason. For code this scan read, the rule needs every file
// read, no code in a language it can't read, and no TLS through the platform; for the repo itself also a lockfile for
// every manifest and every production dependency proven free of public-key crypto.
func (s *Scanner) proveClean(pkgs []ReportPackage) {
	unlocked := len(s.coverage.Unsupported) > 0
	for _, c := range s.coverage.Ecosystems {
		if c.Locked+c.Resolved < c.Manifests {
			unlocked = true
		}
	}
	var unproven []string
	for _, p := range pkgs {
		if p.Visibility == "public" && !p.Dev && p.Status != "clean" && p.Source != "runtime" {
			unproven = append(unproven, p.Name)
		}
	}
	for i := range pkgs {
		p := &pkgs[i]
		if p.Status != "clean" || p.Source != "local-scan" {
			continue
		}
		why := ""
		switch {
		case p.FilesRead != nil && *p.FilesRead == 0:
			why = "no code in a language the scanner reads"
		case len(p.Skipped) > 0:
			why = "some code files were not read"
		case len(p.UnreadLanguage) > 0:
			why = "part of the code is in a language the scanner can't read"
		case len(p.TLS) > 0:
			why = "it makes TLS connections through the platform (" + p.TLS[0].File + ":" + itoa(p.TLS[0].Line) + ")"
		case p.PrivateReason == "this repository" && unlocked:
			why = "a manifest has no lockfile, so the dependency tree is incomplete"
		case p.PrivateReason == "this repository" && len(unproven) > 0:
			why = itoa(len(unproven)) + " production dependencies are not proven free of public-key crypto (" + strings.Join(unproven[:min(3, len(unproven))], ", ") + ")"
		}
		if why != "" {
			p.Status, p.reason = "none-found", "no public-key crypto found, but not proven: "+why
		}
	}
}

func (s *Scanner) applyScan(rp *ReportPackage, d *Dep) {
	skip, limit, published := skipDirs, int64(maxFileBytes), false
	if s.As != "" && d == s.self {
		skip, limit, published = packageSkipDirs, packageFileBytes, true
	}
	res := scanSourceWith(s.Root, d.SourceDir, skip, limit, published)
	rp.Status = res.Status()
	rp.Source = "local-scan"
	rp.Algorithms = res.Algorithms()
	rp.Evidence = res.Evidence
	rp.TLS = res.TLS
	files := res.Files
	rp.FilesRead = &files
	rp.ConfigRead = res.Config
	if len(res.Counts) > 0 {
		rp.Counts = res.Counts
	}
	if len(res.Notes) > 0 {
		rp.Symmetric, rp.SymmetricEvidence = res.Notes, res.NoteEvidence
	}
	if len(res.SkippedFolders) > 0 {
		rp.SkippedFolders = res.SkippedFolders
	}
	if len(res.Unread) > 0 {
		rp.UnreadLanguage = res.Unread
	}
	if len(res.Skipped) > 0 {
		rp.Skipped, rp.SkippedFiles = res.Skipped, res.SkippedAt
	}
	if rp.TLS == nil {
		rp.TLS = []Evidence{} // present and empty: scanned, no platform TLS (absent means not checked)
	}
	if len(res.Evidence) > 0 {
		ev := res.Evidence[0]
		for _, e := range res.Evidence { // prefer a classical hit for the headline
			if res.Classical[e.Algorithm] {
				ev = e
				break
			}
		}
		rp.reason = "found " + ev.Algorithm + " in " + ev.File + ":" + itoa(ev.Line)
	} else if res.Files == 0 {
		rp.reason = "no code files in a language the scanner reads"
	} else if len(res.Skipped) > 0 {
		rp.reason = "no public-key crypto found in the files read; some were not read"
	} else {
		rp.reason = "source scanned, no public-key crypto found"
	}
}

// selfVia lists the repo's direct public production dependencies that the catalogue marks vulnerable.
// Development-only dependencies (test runners, linters) do not ship, so they never decide the status.
func (s *Scanner) selfVia() []string {
	var via []string
	for _, k := range s.order {
		d := s.deps[k]
		if !d.Direct || d.Dev || d.Visibility != "public" || d.Name == "go-stdlib" {
			continue
		}
		// A published package ships only its own registry's dependencies: npm users of flatted never get the
		// crates in the Cargo.toml it also carries.
		if eco, _, ok := strings.Cut(s.As, ":"); ok && s.As != "" && d.Ecosystem != eco && d.Ecosystem != "system" {
			continue
		}
		if e := s.Catalog.Lookup(d.Ecosystem, d.Name); e != nil {
			if st, _, _ := worstCatalogStatus(e, d.allVersions()); st == "vulnerable" {
				via = append(via, d.Name)
			}
		}
	}
	sort.Strings(via)
	return via
}

// multi keeps a version list only when there is more than one.
func multi(vs []string) []string {
	if len(vs) > 1 {
		return vs
	}
	return nil
}
