// Command pqindex scans a repository for dependencies that use quantum-vulnerable public-key crypto.
package main

import (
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
  pqindex version               print the version
  pqindex help                  show this help

Scan flags:
  --out DIR            where to write the two files (default: the scanned path)
  --offline            no network: use the saved catalogue (else the built-in one) and look nothing up
  --catalog FILE       use a catalogue file
  --catalog-url URL    fetch the catalogue from URL (default: PQINDEX_CATALOG_URL, else pqindex.dev)
  --private PATTERN    treat matching package names as private (repeatable), e.g. '@acme/*'
  --no-source          do not scan package source code
  --resolve            also look up direct dependencies the catalogue doesn't list (see below)
  --no-resolve         don't fill in dependency trees from the registries
  --verbose            print every warning
  --as ECO:NAME[@VER]  treat the scanned folder as this published package (e.g. npm:jsonwebtoken@9.0.2)
  --json               print the full report as JSON on stdout

The catalogue (which packages use which crypto) is fetched each run and saved; an unchanged
catalogue is not downloaded again. Nothing about your code is sent.

Manifests without a lockfile: their dependency trees are filled in from the public registries
(PyPI, Maven Central and its mirror, nuget.org, npm, crates.io, Packagist, pub.dev). Only the names
of packages the public catalogue already lists are sent, and what those packages depend on; a
dependency the catalogue doesn't know (it may be your company's own) is never sent unless you add
--resolve. Packages marked private (--private, private registries) are never sent.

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
	catFile := fs.String("catalog", "", "")
	catURL := fs.String("catalog-url", "", "")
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
		fmt.Fprintln(stderr, "pqindex scan takes one path")
		return 2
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

	copts := catalogOpts{File: *catFile, URL: *catURL, Offline: *offline}
	cat, err := loadCatalog(copts, warn)
	if !*offline && *catFile == "" {
		defer updateNotice(stderr) // after the scan: a newer release, if the catalogue named one
	}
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
	report.CatalogSource, report.CatalogPackages, report.CatalogBuiltIn = cat.Source, len(cat.Packages), cat.BuiltIn
	if warned > 3 && !*verbose {
		fmt.Fprintf(stderr, "warning: %d more unreadable manifests skipped (--verbose lists them)\n", warned-3)
	}

	outDir := root
	if *out != "" {
		if outDir, err = filepath.Abs(*out); err == nil {
			err = os.MkdirAll(outDir, 0o755)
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
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.Encode(report)
		printSummary(stderr, report, reportPath, uploadPath)
		return 0
	}
	printSummary(stdout, report, reportPath, uploadPath)
	return 0
}
