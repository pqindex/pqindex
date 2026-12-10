package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
)

// Report is pq-report.json (docs/contracts.md §2). It never leaves the machine.
type Report struct {
	Tool            string                `json:"tool"`
	Version         string                `json:"version"`
	CatalogVersion  string                `json:"catalog_version"`
	CatalogSource   string                `json:"catalog_source,omitempty"`   // built-in | fetched from <host> | saved copy from <date> | file <path>
	CatalogPackages int                   `json:"catalog_packages,omitempty"` // entries in the catalogue used
	CatalogBuiltIn  bool                  `json:"-"`
	GeneratedAt     string                `json:"generated_at"`
	Repo            ReportRepo            `json:"repo"`
	Summary         Summary               `json:"summary"`
	Coverage        Coverage              `json:"coverage"`
	Symmetric       map[string]*AlgoCount `json:"symmetric,omitempty"` // repo-wide symmetric-cipher notes
	Packages        []ReportPackage       `json:"packages"`
}

type ReportRepo struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

type Summary struct {
	Total      int `json:"total"`
	Public     int `json:"public"`
	Private    int `json:"private"`
	Vulnerable int `json:"vulnerable"`
	PQOptional int `json:"pq_optional"`
	Partial    int `json:"partial"`
	PQReady    int `json:"pq_ready"`
	Unknown    int `json:"unknown"`
	Clean      int `json:"clean"`
}

type ReportPackage struct {
	Ecosystem     string       `json:"ecosystem"`
	Name          string       `json:"name"`
	Version       string       `json:"version"`            // the version that decides the status (the worst, when several)
	Versions      []string     `json:"versions,omitempty"` // every version in the repo, oldest first, when more than one
	Direct        bool         `json:"direct"`
	Dev           bool         `json:"dev,omitempty"`
	Visibility    string       `json:"visibility"`
	PrivateReason string       `json:"private_reason,omitempty"`
	Manifest      string       `json:"manifest"`
	Status        string       `json:"status"`
	Source        string       `json:"source"`
	Algorithms    []string     `json:"algorithms"`
	Via           []string     `json:"via"`
	Evidence      []Evidence   `json:"evidence"`
	TLS           []Evidence   `json:"tls,omitempty"`      // platform TLS seen in a scanned package's own code
	Reason        string       `json:"reason,omitempty"`   // runtime rows: which version, from where, and what it means
	Cause         string       `json:"cause,omitempty"`    // go-stdlib: version | setting | library (gotls.go)
	Settings      []TLSSetting `json:"settings,omitempty"` // go-stdlib: cited Go TLS settings (gotls.go)
	// Confirm qualifies a status the scan could not prove: unconfirmed (a person has to look, or a declared range
	// admits a fixed release) or unchecked (files the check needs were not read). Empty: the status stands.
	Confirm       string         `json:"confirm,omitempty"`
	ConfirmReason string         `json:"confirm_reason,omitempty"`
	FilesRead     *int           `json:"files_read,omitempty"`    // local scans: code files read
	Skipped       map[string]int `json:"skipped,omitempty"`       // local scans: code files not read, by reason
	SkippedFiles  []SkippedFile  `json:"skipped_files,omitempty"` // the first 100 of them (this report stays local)
	// Every hit, by algorithm (the evidence above keeps only the first few examples).
	Counts         map[string]*AlgoCount `json:"counts,omitempty"`
	ConfigRead     int                   `json:"config_read,omitempty"`
	SkippedFolders map[string]int        `json:"skipped_folders,omitempty"`
	UnreadLanguage map[string]int        `json:"unread_language,omitempty"`
	// Symmetric ciphers: AES-128 (weakened by a quantum computer; CNSA 2.0 asks for AES-256) and DES, 3DES, RC4
	// (broken today). Notes only: they never change the status.
	Symmetric         map[string]*AlgoCount `json:"symmetric,omitempty"`
	SymmetricEvidence []Evidence            `json:"symmetric_evidence,omitempty"`
	reason            string                // one-line explanation for the terminal table
}

// UploadFile is pq-public.json (docs/contracts.md §3): public packages only.
type UploadFile struct {
	Tool        string          `json:"tool"`
	Version     string          `json:"version"`
	Kind        string          `json:"kind"`
	GeneratedAt string          `json:"generated_at"`
	RepoName    string          `json:"repo_name"`
	Packages    []UploadPackage `json:"packages"`
	Coverage    UploadCoverage  `json:"coverage"`
}

// UploadCoverage is the inventory-confidence summary without any manifest path.
type UploadCoverage struct {
	Ecosystems       map[string]EcoCounts `json:"ecosystems"`
	UnsupportedKinds map[string]int       `json:"unsupported_kinds"`
	Source           SourceCoverage       `json:"source"` // counts only: no paths
}

type EcoCounts struct {
	Manifests  int `json:"manifests"`
	Locked     int `json:"locked"`
	Resolved   int `json:"resolved,omitempty"`
	Direct     int `json:"direct"`
	Transitive int `json:"transitive"`
	DevOnly    int `json:"dev_only"`
	Unknown    int `json:"unknown"`
}

type UploadPackage struct {
	Ecosystem string   `json:"ecosystem"`
	Name      string   `json:"name"`
	Version   string   `json:"version"`
	Versions  []string `json:"versions,omitempty"` // every version in the repo when more than one
	Direct    bool     `json:"direct"`
}

var now = func() time.Time { return time.Now().UTC() }

func buildReport(s *Scanner, pkgs []ReportPackage) *Report {
	sort.SliceStable(pkgs, func(i, j int) bool {
		a, b := pkgs[i], pkgs[j]
		if statusRank[a.Status] != statusRank[b.Status] {
			return statusRank[a.Status] > statusRank[b.Status]
		}
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		return a.Name < b.Name
	})
	r := &Report{Tool: "pqindex", Version: version, CatalogVersion: s.Catalog.Version,
		GeneratedAt: now().Format(time.RFC3339),
		Repo:        ReportRepo{Name: filepath.Base(s.Root), Path: s.Root}, Packages: pkgs, Coverage: s.coverage}
	if r.Coverage.Ecosystems == nil {
		r.Coverage.Ecosystems = map[string]*EcoCoverage{}
	}
	if r.Coverage.Unsupported == nil {
		r.Coverage.Unsupported = []UnsupportedFile{}
	}
	r.Coverage.Source.Skipped = map[string]int{}
	if n := len(readUnfetched(s.Root)); n > 0 {
		r.Coverage.Source.Skipped[skipNotFetched] = n
	}
	for _, p := range pkgs {
		if p.FilesRead != nil {
			r.Coverage.Source.FilesRead += *p.FilesRead
		}
		for k, v := range p.Skipped {
			r.Coverage.Source.Skipped[k] += v
		}
		r.Coverage.Source.ConfigRead += p.ConfigRead
		for k, v := range p.SkippedFolders {
			if r.Coverage.Source.SkippedFolders == nil {
				r.Coverage.Source.SkippedFolders = map[string]int{}
			}
			r.Coverage.Source.SkippedFolders[k] += v
		}
		for k, v := range p.UnreadLanguage {
			if r.Coverage.Source.UnreadLanguage == nil {
				r.Coverage.Source.UnreadLanguage = map[string]int{}
			}
			r.Coverage.Source.UnreadLanguage[k] += v
		}
		for k, v := range p.Symmetric {
			if r.Symmetric == nil {
				r.Symmetric = map[string]*AlgoCount{}
			}
			c := r.Symmetric[k]
			if c == nil {
				c = &AlgoCount{}
				r.Symmetric[k] = c
			}
			c.Places += v.Places
			c.Files += v.Files
		}
	}
	for _, p := range pkgs {
		if c := r.Coverage.Ecosystems[p.Ecosystem]; c != nil && p.Visibility == "public" && p.Name != "go-stdlib" {
			if p.Direct {
				c.Direct++
			} else {
				c.Transitive++
			}
			if p.Dev {
				c.DevOnly++
			}
			if p.Status == "unknown" {
				c.Unknown++
			}
		}
		r.Summary.Total++
		if p.Visibility == "private" {
			r.Summary.Private++
		} else {
			r.Summary.Public++
		}
		switch p.Status {
		case "vulnerable":
			r.Summary.Vulnerable++
		case "pq-optional":
			r.Summary.PQOptional++
		case "partial":
			r.Summary.Partial++
		case "pq-ready":
			r.Summary.PQReady++
		case "clean", "none-found":
			r.Summary.Clean++
		default:
			r.Summary.Unknown++
		}
	}
	return r
}

// Upload derives the public-only shareable file from a report.
func (r *Report) Upload() *UploadFile {
	u := &UploadFile{Tool: r.Tool, Version: r.Version, Kind: "public-dependencies", GeneratedAt: r.GeneratedAt,
		RepoName: r.Repo.Name, Packages: []UploadPackage{}}
	for _, p := range r.Packages {
		if p.Visibility != "public" {
			continue
		}
		u.Packages = append(u.Packages, UploadPackage{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version, Versions: p.Versions, Direct: p.Direct})
	}
	u.Coverage = UploadCoverage{Ecosystems: map[string]EcoCounts{}, UnsupportedKinds: map[string]int{}, Source: r.Coverage.Source}
	for eco, c := range r.Coverage.Ecosystems {
		u.Coverage.Ecosystems[eco] = EcoCounts{c.Manifests, c.Locked, c.Resolved, c.Direct, c.Transitive, c.DevOnly, c.Unknown}
	}
	for _, x := range r.Coverage.Unsupported {
		u.Coverage.UnsupportedKinds[x.Kind]++
	}
	return u
}

func writeJSON(file string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(file, append(b, '\n'), 0o644)
}

func itoa(n int) string { return strconv.Itoa(n) }

var statusLabel = map[string]string{
	"vulnerable": "RSA/ECC", "pq-optional": "PQ-AVAIL", "partial": "PARTIAL", "pq-ready": "PQ-READY", "clean": "no PKC", "none-found": "none found", "unknown": "unknown",
}

// printSummary writes the compact terminal summary.
func printSummary(w io.Writer, r *Report, reportPath, uploadPath string) {
	s := r.Summary
	fmt.Fprintf(w, "pqindex %s · %s · catalogue %s", r.Version, r.Repo.Name, r.CatalogVersion)
	if r.CatalogSource != "" {
		fmt.Fprintf(w, " · %s packages, %s", thousands(r.CatalogPackages), r.CatalogSource)
	}
	fmt.Fprint(w, "\n\n")
	fmt.Fprintf(w, "%d packages (%d public, %d private)\n", s.Total, s.Public, s.Private)
	fmt.Fprintf(w, "  %d RSA/ECC · %d PQ available · %d partial · %d PQ-ready · %d no public-key crypto · %d unknown (not checked)\n",
		s.Vulnerable, s.PQOptional, s.Partial, s.PQReady, s.Clean, s.Unknown)
	printCoverage(w, r.Coverage)
	if len(r.Symmetric) > 0 {
		var parts []string
		for _, k := range []string{"AES-128", "3DES", "DES", "RC4"} {
			if v := r.Symmetric[k]; v != nil {
				parts = append(parts, fmt.Sprintf("%s in %d places", k, v.Places))
			}
		}
		fmt.Fprintf(w, "  symmetric (notes, not the status): %s\n", strings.Join(parts, ", "))
	}
	if r.CatalogBuiltIn && s.Unknown > 0 {
		fmt.Fprintf(w, "  note: this used the built-in catalogue (%d runtime rules only), so most packages read unknown.\n", r.CatalogPackages)
		fmt.Fprintln(w, "        Run it online, or with --catalog-url, to check against the full catalogue.")
	}
	fmt.Fprintln(w)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	rows := 0
	for _, p := range r.Packages {
		if p.Status == "clean" || p.Status == "none-found" || p.Status == "unknown" {
			continue
		}
		if rows == 0 {
			fmt.Fprintln(tw, "STATUS\tECO\tPACKAGE\tVISIBILITY\tWHY")
		}
		rows++
		pkg := p.Name
		if p.Version != "" {
			pkg += "@" + p.Version
		}
		if n := len(p.Versions); n > 1 {
			pkg += fmt.Sprintf(" (+%d other version%s)", n-1, map[bool]string{true: "s"}[n > 2])
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", statusLabel[p.Status], p.Ecosystem, pkg, p.Visibility, p.reason)
	}
	tw.Flush()
	if rows == 0 {
		fmt.Fprintln(w, "No quantum-vulnerable crypto found in catalogued or scanned packages.")
	}
	var unscanned []string
	for _, p := range r.Packages {
		if p.Visibility == "private" && p.Status == "unknown" {
			unscanned = append(unscanned, p.Name+" ("+p.Ecosystem+")")
		}
	}
	if len(unscanned) > 0 {
		fmt.Fprintf(w, "\n%d private package(s) had no local source to scan: %s\n", len(unscanned), strings.Join(unscanned, ", "))
	}
	fmt.Fprintf(w, "\nFull report (stays on this machine): %s\n", reportPath)
	fmt.Fprintf(w, "Shareable file:                      %s\n", uploadPath)
	fmt.Fprintln(w, "The shareable file holds public packages only — no private names, paths or evidence.")
}

func readLines(file string) ([]string, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		out = append(out, strings.TrimSpace(sc.Text()))
	}
	return out, sc.Err()
}

// printCoverage is the inventory-confidence line: how much of the dependency tree was actually resolved.
func printCoverage(w io.Writer, c Coverage) {
	ecos := make([]string, 0, len(c.Ecosystems))
	for e := range c.Ecosystems {
		ecos = append(ecos, e)
	}
	sort.Strings(ecos)
	var parts []string
	for _, e := range ecos {
		x := c.Ecosystems[e]
		p := fmt.Sprintf("%s %d/%d locked", e, x.Locked, x.Manifests)
		reg := map[string]string{"pypi": "PyPI", "maven": "Maven Central", "nuget": "nuget.org", "npm": "npm", "cargo": "crates.io",
			"packagist": "Packagist", "pub": "pub.dev"}[e]
		if x.Resolved > 0 {
			p += fmt.Sprintf(" (%d resolved from %s)", x.Resolved, reg)
		}
		if x.NotLookedUp > 0 {
			p += fmt.Sprintf(" (%d not in the catalogue, not looked up: --resolve looks them up on %s)", x.NotLookedUp, reg)
		}
		parts = append(parts, p)
	}
	if len(parts) > 0 {
		fmt.Fprintf(w, "  inventory: %s\n", strings.Join(parts, " · "))
	}
	if c.Source.FilesRead > 0 || c.Source.SkippedTotal() > 0 {
		line := fmt.Sprintf("  code: %s files read", thousands(c.Source.FilesRead))
		if n := c.Source.SkippedTotal(); n > 0 {
			why := map[string]string{skipOverSize: "larger than the file size limit", skipOverCount: "past the file count limit",
				skipUnreadable: "unreadable", skipNotFetched: "not downloaded for the scan"}
			var parts []string
			for _, k := range []string{skipOverSize, skipOverCount, skipUnreadable, skipNotFetched} {
				if v := c.Source.Skipped[k]; v > 0 {
					parts = append(parts, fmt.Sprintf("%s %s", thousands(v), why[k]))
				}
			}
			line += fmt.Sprintf(" · %s not read (%s), so this can't show the code is free of public-key crypto; pq-report.json lists them",
				thousands(n), strings.Join(parts, ", "))
		}
		if c.Source.ConfigRead > 0 {
			line += fmt.Sprintf(" · %s configuration, key and certificate files", thousands(c.Source.ConfigRead))
		}
		fmt.Fprintln(w, line)
		if sf := c.Source.SkippedFolders; len(sf) > 0 {
			var parts []string
			for _, k := range []struct{ key, what string }{{"fixtures", "test fixtures"}, {"build_output", "build output"}, {"hidden", "hidden folders"}} {
				if v := sf[k.key]; v > 0 {
					if len(parts) == 0 {
						parts = append(parts, fmt.Sprintf("%s code files in %s", thousands(v), k.what))
					} else {
						parts = append(parts, fmt.Sprintf("%s in %s", thousands(v), k.what))
					}
				}
			}
			fmt.Fprintf(w, "  not read by design: %s\n", strings.Join(parts, ", "))
		}
		if ul := c.Source.UnreadLanguage; len(ul) > 0 {
			n, exts := 0, []string{}
			for k, v := range ul {
				n += v
				exts = append(exts, k)
			}
			sort.Strings(exts)
			fmt.Fprintf(w, "  code in languages not read: %s files (%s), so this can't show the code is free of public-key crypto\n", thousands(n), strings.Join(exts, " "))
		}
	}
	if len(c.Unsupported) > 0 {
		kinds := map[string]int{}
		for _, u := range c.Unsupported {
			kinds[u.Kind]++
		}
		var ks []string
		for k, n := range kinds {
			ks = append(ks, fmt.Sprintf("%s ×%d", k, n))
		}
		sort.Strings(ks)
		fmt.Fprintf(w, "  not read yet: %s — transitive dependencies from these are missing\n", strings.Join(ks, ", "))
	}
}

// thousands formats 11797 as 11,797.
func thousands(n int) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
