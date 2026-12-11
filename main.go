// Command pqindex scans a repository for dependencies that use quantum-vulnerable public-key crypto.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

var version = "dev" // set with -ldflags "-X main.version=..."

const usage = `pqindex — find dependencies that rely on quantum-vulnerable crypto

Usage:
  pqindex scan [path] [flags]   scan a repository (default ".")
  pqindex scan URL [flags]      clone a repo (latest commit only) to a temporary folder, scan it, delete it;
                                e.g. https://github.com/owner/repo, github.com/owner/repo, git@host:owner/repo
  pqindex version               print the version
  pqindex help                  show this help

Scan flags:
  --out DIR            where to write the two files (default: the scanned path; for a URL, this folder)
  --compare            compare the public package list with pqindex.dev without asking
  --no-compare         don't compare, and don't ask
  --offline            no network at all: no registry lookups, no compare
  --private PATTERN    treat matching package names as private (repeatable), e.g. '@acme/*'
  --no-source          do not scan package source code
  --resolve            also look up direct dependencies the built-in rules don't list (see below)
  --no-resolve         don't fill in dependency trees from the registries
  --verbose            print every warning
  --as ECO:NAME[@VER]  treat the scanned folder as this published package (e.g. npm:jsonwebtoken@9.0.2)
  --json               print the full report as JSON on stdout

Package statuses come from comparing the public package list with pqindex.dev. After the scan it
asks first (or --compare / --no-compare decide). A compare sends public package names and versions,
and inventory counts: no code, no paths, no private packages, no repo name. Packages the index
doesn't know yet are queued to be checked. A public repo's URL goes with it, so the index can scan
the repo too; a private repo's is never sent.
Runtimes (Go, Node.js, the JDK, OpenSSL) and their TLS settings are checked locally.

Manifests without a lockfile: their dependency trees are filled in from the public registries
(PyPI, Maven Central and its mirror, nuget.org, npm, crates.io, Packagist, pub.dev). Only the names
of packages the built-in rules list are sent, and what those packages depend on; any other
dependency (it may be your company's own) is never sent unless you add --resolve. Packages marked private (--private, private registries) are never sent.

Writes pq-report.json (everything, stays on your machine) and
pq-public.json (public packages only, with no file paths: safe to share).
`

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "pqindex %s\n", version)
		return 0
	case "help", "--help", "-h":
		fmt.Fprint(stdout, usage)
		return 0
	case "scan":
		return runScan(args[1:], stdout, stderr)
	}
	fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
	return 2
}

func runScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	out := fs.String("out", "", "")
	catFile := fs.String("catalog", "", "") // tests: a catalogue file in place of the built-in rules
	doCompare := fs.Bool("compare", false, "")
	noCompare := fs.Bool("no-compare", false, "")
	noSource := fs.Bool("no-source", false, "")
	resolveTrees := fs.Bool("resolve", false, "")
	noResolve := fs.Bool("no-resolve", false, "")
	offline := fs.Bool("offline", false, "")
	asJSON := fs.Bool("json", false, "")
	verbose := fs.Bool("verbose", false, "")
	var private multiFlag
	fs.Var(&private, "private", "")
	as := fs.String("as", "", "")

	// Allow flags before and after the path.
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return 2
		}
		if fs.NArg() == 0 {
			break
		}
		positional = append(positional, fs.Arg(0))
		args = fs.Args()[1:]
	}
	target := "."
	if len(positional) > 0 {
		target = positional[0]
	}
	if len(positional) > 1 {
		fmt.Fprintf(stderr, "pqindex scan takes one folder or repo address, got %d: %s\n", len(positional), strings.Join(positional, " "))
		return 2
	}
	if target == "-" {
		fmt.Fprintln(stderr, "pqindex scan takes a folder or repo address, not \"-\"")
		return 2
	}
	remote, isRemote := remoteTarget(target)
	if isRemote {
		dir, cleanup, err := cloneRemote(remote, stderr)
		if err != nil {
			fmt.Fprintln(stderr, "pqindex:", err)
			return 1
		}
		defer cleanup()
		target = dir
		if *out == "" {
			*out = "." // the clone is deleted after the scan: write the two files here instead
		}
	}
	root, err := filepath.Abs(target)
	if err == nil && !isDir(root) {
		err = fmt.Errorf("%s is not a directory", target)
	}
	if err != nil {
		fmt.Fprintln(stderr, "pqindex:", err)
		return 1
	}
	var warned int
	warn := func(msg string) {
		warned++
		if *verbose || warned <= 3 {
			fmt.Fprintln(stderr, "warning:", msg)
		}
	}

	cat, err := loadCatalog(*catFile)
	if err != nil {
		fmt.Fprintln(stderr, "pqindex:", err)
		return 1
	}
	s := NewScanner(root, cat)
	s.PrivatePatterns = private
	s.NoSource = *noSource
	s.Resolve = *resolveTrees && !*offline && !*noResolve
	s.ResolveKnown = !*offline && !*noResolve
	s.As = *as
	s.Warn = warn
	report := s.Run()
	if isRemote {
		report.Repo.Path = remote
	}
	report.CatalogSource, report.CatalogPackages, report.CatalogBuiltIn = cat.Source, len(cat.Packages), cat.BuiltIn
	if warned > 3 && !*verbose {
		fmt.Fprintf(stderr, "warning: %d more unreadable manifests skipped (--verbose lists them)\n", warned-3)
	}

	outDir := root
	if *out != "" {
		if outDir, err = filepath.Abs(*out); err == nil {
			err = os.MkdirAll(outDir, 0o755) // #nosec G301 -- the --out directory holds the user's reports
		}
		if err != nil {
			fmt.Fprintln(stderr, "pqindex:", err)
			return 1
		}
	}
	reportPath := filepath.Join(outDir, "pq-report.json")
	uploadPath := filepath.Join(outDir, "pq-public.json")
	if err := writeJSON(reportPath, report); err != nil {
		fmt.Fprintln(stderr, "pqindex:", err)
		return 1
	}
	if err := writeJSON(uploadPath, report.Upload()); err != nil {
		fmt.Fprintln(stderr, "pqindex:", err)
		return 1
	}
	w := stdout
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.Encode(report)
		w = stderr
	}
	p := colorFor(w)
	printScanned(w, report, p)
	c, why := offerCompare(w, root, report.Upload(), *offline || *noCompare, *doCompare)
	printReport(w, report, c, why, s.verdictFor(report), cat, reportPath, uploadPath, p)
	if c != nil {
		updateNotice(stderr)
	}
	return 0
}

// offerCompare compares the public package list with pqindex.dev when the person says yes (or --compare).
// Without a terminal to ask on, and without --compare, nothing is sent. No result: why says why.
func offerCompare(w io.Writer, root string, u *UploadFile, never, yes bool) (*compareResult, string) {
	switch {
	case len(u.Packages) == 0:
		return nil, "there are none"
	case never:
		return nil, "--offline or --no-compare"
	}
	in := bufio.NewReader(os.Stdin)
	if !yes {
		if !interactive() {
			return nil, "no terminal to ask on"
		}
		fmt.Fprintln(w)
		if !ask(in, w, "Compare the public package list with pqindex.dev?") {
			return nil, "you said no"
		}
		fmt.Fprintln(w, "  Sends package names and versions only. No code, paths or private packages.")
	}
	repo := originURL(root)
	if repo != "" && !publicRepo(repo) {
		repo = "" // private (or unreachable): never sent
	}
	r, err := compare(u, repo)
	if err != nil {
		return nil, "the compare failed: " + err.Error()
	}
	return r, ""
}
