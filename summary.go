package main

// The terminal report asks the four questions a repo's summary page on pqindex.dev asks: are we affected, what did we
// verify, what should we do now, and when will it be complete. It is drawn from this scan and, when the person said
// yes, from the compare with pqindex.dev. pq-report.json keeps the detail.

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// paint colours text on a terminal, and leaves it plain in a file, a pipe, or with NO_COLOR set.
type paint bool

func (p paint) c(code, s string) string {
	if !p || s == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}
func (p paint) red(s string) string    { return p.c("31", s) }
func (p paint) orange(s string) string { return p.c("38;5;208", s) }
func (p paint) amber(s string) string  { return p.c("33", s) }
func (p paint) green(s string) string  { return p.c("32", s) }
func (p paint) dim(s string) string    { return p.c("2", s) }
func (p paint) bold(s string) string   { return p.c("1", s) }

func colorFor(w io.Writer) paint {
	f, ok := w.(*os.File)
	if !ok || os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// width is the terminal width to wrap to: $COLUMNS when the shell exports it, else 100. One column short of it:
// a line that fills the last column makes many terminals wrap early and print a blank line after it.
func width() int {
	if n, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && n >= 60 {
		return min(n, 140) - 1
	}
	return 99
}

func (p paint) status(st string) string {
	label := statusLabel[st]
	switch st {
	case "vulnerable":
		return p.c("1;31", label)
	case "partial":
		return p.c("1;38;5;208", label)
	case "pq-optional":
		return p.c("1;33", label)
	case "pq-ready":
		return p.c("1;32", label)
	}
	return p.dim(label)
}

// halves is the site's kex / sig marker: ✗ classical, ◐ post-quantum available but off, ✓ post-quantum by default.
func (p paint) halves(h map[string]string) (plain, coloured string) {
	var pl, co []string
	for _, k := range []string{"kex", "sig"} {
		var icon string
		var paintIt func(string) string
		switch h[k] {
		case "classical":
			icon, paintIt = "✗", p.red
		case "available":
			icon, paintIt = "◐", p.amber
		case "on":
			icon, paintIt = "✓", p.green
		default:
			continue
		}
		pl = append(pl, icon+" "+k)
		co = append(co, paintIt(icon+" "+k))
	}
	if len(pl) == 0 {
		return "—", p.dim("—")
	}
	return strings.Join(pl, " "), strings.Join(co, " ")
}

// A finding is one row of "are we affected?": the repo's own code, a runtime, or a dependency.
type finding struct {
	key, name, status, kind string // kind: code | runtime | dependency
	direct, shipped         bool
	halves                  map[string]string
	where, next             string
	since                   bool // a post-quantum option exists: an upgrade or a switch-on
}

var attentionStatus = map[string]bool{"vulnerable": true, "pq-optional": true, "partial": true}

func findingKey(eco, name string) string { return eco + "\x00" + strings.ToLower(name) }

func orList(since string) string { return strings.ReplaceAll(since, " || ", " or ") }

// nextStep is the summary page's "next step" for a dependency.
func nextStep(status, since string, below bool, path string) string {
	path = strings.TrimSpace(path)
	switch {
	case status == "vulnerable" && since != "" && below:
		return strings.TrimSpace("Upgrade to " + orList(since) + " or later. " + path)
	case status == "pq-optional":
		if path == "" {
			path = "a post-quantum option exists."
		}
		return "Switch on: " + path
	case status == "partial":
		return strings.TrimSpace("Half done. " + path)
	}
	return strings.TrimSpace("Track: no post-quantum option upstream yet. " + path)
}

func relation(direct bool, version string) string {
	s := "direct dependency"
	if !direct {
		s = "transitive dependency"
	}
	if version != "" {
		s += " @" + version
	}
	return s
}

// collectFindings gathers what needs attention: rows this scan settled (the repo's own code, runtimes, the built-in
// rules) and the rows the compare returned, which take the local dependency facts (dev only, direct) from the report.
func collectFindings(r *Report, c *compareResult, cat *Catalog, verdict runtimeVerdict) (out []finding, undeclared []string) {
	pkgs := append([]ReportPackage(nil), r.Packages...)
	local := map[string]*ReportPackage{}
	for i := range pkgs {
		local[findingKey(pkgs[i].Ecosystem, pkgs[i].Name)] = &pkgs[i]
	}
	seen := map[string]bool{}
	followers := map[string]int{} // runtime row key → packages whose TLS key exchange is that runtime's
	if c != nil && verdict != nil {
		for _, f := range c.Runtime {
			rp := verdict(f.Ecosystem)
			if rp.Name == "" {
				continue
			}
			k := findingKey(rp.Ecosystem, rp.Name)
			if followers[k] == 0 && local[k] == nil {
				cp := rp
				local[k] = &cp
				pkgs = append(pkgs, rp) // the runtime decides these packages, so it is a row of its own
			}
			followers[k]++
		}
	}
	for _, p := range pkgs {
		k := findingKey(p.Ecosystem, p.Name)
		runtime := p.Source == "runtime" || (p.Ecosystem == "go" && p.Name == "go-stdlib")
		if runtime && p.Status == "unknown" && (followers[k] > 0 || len(p.Via) > 0 || len(p.Evidence) > 0) && !seen[k] {
			seen[k] = true
			n := followers[k]
			why := p.reason
			if n > 0 {
				why += fmt.Sprintf(": %d package%s connect over TLS through it", n, plural(n))
			}
			undeclared = append(undeclared, why)
			continue
		}
		if !attentionStatus[p.Status] || seen[k] {
			continue
		}
		seen[k] = true
		f := finding{key: k, name: p.Name, status: p.Status, direct: p.Direct, shipped: !p.Dev}
		var e *CatalogEntry
		if cat != nil {
			e = cat.Lookup(p.Ecosystem, p.Name)
		}
		since, path := "", ""
		if e != nil {
			path = e.PQPath
			if e.PQSince != nil {
				since = *e.PQSince
			}
		}
		switch {
		case runtime:
			f.kind = "runtime"
			label := runtimeLabel[p.Name]
			if p.Name == "go-stdlib" {
				label = "Go standard library"
			}
			f.where = strings.TrimSpace(label + " " + p.Version)
			if p.Manifest != "" {
				f.where += " · from " + p.Manifest
			}
			if n := followers[k]; n > 0 {
				f.where += fmt.Sprintf(" · %d package%s connect over TLS through it", n, plural(n))
			}
			f.halves = map[string]string{"kex": "classical", "sig": "classical"}
			if p.Status != "vulnerable" {
				f.halves["kex"] = "on"
			}
			switch {
			case p.Cause == "setting" || p.Cause == "library":
				f.next = "Change the setting that keeps key exchange classical: " + p.reason
			case p.Status == "vulnerable" && since != "":
				f.next, f.since = strings.TrimSpace("Upgrade to "+orList(since)+" or later. "+path), true
			default:
				f.next = nextStep(p.Status, since, false, path)
			}
		case p.Visibility == "private":
			f.kind, f.shipped = "code", true
			f.where = "our code · " + p.reason
			f.next = "Ours to change: move this call to a post-quantum or hybrid scheme when the library it uses offers one."
		default:
			f.kind = "dependency"
			f.where = relation(p.Direct, p.Version) + " · " + p.reason
			below := since != "" && p.Status == "vulnerable"
			f.next, f.since = nextStep(p.Status, since, below, path), since != "" || p.Status == "pq-optional"
		}
		if p.Confirm != "" {
			f.where += " · " + p.Confirm + ": " + p.ConfirmReason
		}
		out = append(out, f)
	}
	if c != nil {
		for _, a := range c.Attention {
			k := findingKey(a.Ecosystem, a.Name)
			if seen[k] {
				continue
			}
			seen[k] = true
			f := finding{key: k, name: a.Name, status: a.Status, kind: "dependency", direct: a.Direct, shipped: true, halves: a.Halves}
			if p := local[k]; p != nil {
				f.direct, f.shipped = p.Direct, !p.Dev
			}
			f.where = relation(f.direct, a.Version)
			if len(a.Algorithms) > 0 {
				f.where += " · " + strings.Join(a.Algorithms, " ")
			}
			if len(a.Usage) > 0 {
				f.where += " · " + strings.Join(a.Usage, ", ")
			}
			f.next = nextStep(a.Status, a.PQSince, a.BelowSince, a.PQPath)
			f.since = a.PQSince != "" || a.Status == "pq-optional"
			out = append(out, f)
		}
	}
	kindRank := map[string]int{"code": 0, "runtime": 1, "dependency": 2}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if statusRank[a.status] != statusRank[b.status] {
			return statusRank[a.status] > statusRank[b.status]
		}
		if kindRank[a.kind] != kindRank[b.kind] {
			return kindRank[a.kind] < kindRank[b.kind]
		}
		if a.direct != b.direct {
			return a.direct
		}
		return a.name < b.name
	})
	return out, undeclared
}

// names lists the first few, then how many more.
func names(fs []finding, max int) string {
	var n []string
	for i, f := range fs {
		if i == max {
			n = append(n, fmt.Sprintf("and %d more", len(fs)-max))
			break
		}
		n = append(n, f.name)
	}
	return strings.Join(n, ", ")
}

// wrap breaks text into lines of at most w columns.
func wrap(text string, w int) []string {
	var lines []string
	line := ""
	for _, word := range strings.Fields(text) {
		if line != "" && utf8.RuneCountInString(line)+1+utf8.RuneCountInString(word) > w {
			lines = append(lines, line)
			line = ""
		}
		if line != "" {
			line += " "
		}
		line += word
	}
	if line != "" || len(lines) == 0 {
		lines = append(lines, line)
	}
	return lines
}

func pad(s string, w int) string {
	if n := utf8.RuneCountInString(s); n < w {
		return s + strings.Repeat(" ", w-n)
	}
	return s
}

// para prints a paragraph wrapped under an indent; colour is applied per word so wrapping stays right.
func para(w io.Writer, indent, text string, width int) {
	for _, l := range wrap(text, width-len(indent)) {
		fmt.Fprintln(w, indent+l)
	}
}

// bullet prints one "·" item, wrapped with a hanging indent.
func bullet(w io.Writer, text string, W int, colour func(string) string) {
	for i, l := range wrap(text, W-4) {
		lead := "  · "
		if i > 0 {
			lead = "    "
		}
		fmt.Fprintln(w, colour(lead+l))
	}
}

// printScanned is the line before the compare question: what was read.
func printScanned(w io.Writer, r *Report, p paint) {
	fmt.Fprintf(w, "%s %s · %s · post-quantum readiness · %s\n", p.bold("pqindex"), r.Version, p.bold(r.Repo.Name), now().Format("2006-01-02"))
	s := r.Summary
	line := fmt.Sprintf("Read %s packages (%d public, %d private)", thousands(s.Total), s.Public, s.Private)
	if src := r.Coverage.Source; src.FilesRead > 0 {
		line += fmt.Sprintf(" and %s code files", thousands(src.FilesRead))
	}
	fmt.Fprintln(w, p.dim(line+"."))
}

// printReport is the summary: the four questions of a pqindex.dev summary page. c is nil when nothing was compared;
// notCompared then says why.
func printReport(w io.Writer, r *Report, c *compareResult, notCompared string, verdict runtimeVerdict, cat *Catalog, reportPath, uploadPath string, p paint) {
	W := width()
	fs, undeclared := collectFindings(r, c, cat, verdict)
	var shipped, notShipped []finding
	for _, f := range fs {
		if f.shipped {
			shipped = append(shipped, f)
		} else {
			notShipped = append(notShipped, f)
		}
	}
	h2 := func(t string) { fmt.Fprintf(w, "\n%s %s\n", p.dim("##"), p.bold(t)) }

	// are we affected?
	h2("are we affected?")
	switch {
	case len(shipped) > 0:
		deps, direct := 0, 0
		kexKnown, kexRisk, unknownHalves := false, 0, false
		for _, f := range shipped {
			if f.kind != "code" {
				deps++
				if f.direct {
					direct++
				}
			}
			if f.halves == nil {
				unknownHalves = true
			} else {
				kexKnown = true
				if v := f.halves["kex"]; v != "" && v != "on" {
					kexRisk++
				}
			}
		}
		yes := p.orange("Yes.")
		if kexRisk > 0 {
			yes = p.red("Yes.")
		}
		text := fmt.Sprintf("This repo has %d finding%s associated with classical public-key cryptography", len(shipped), plural(len(shipped)))
		if deps > 0 {
			text += fmt.Sprintf(" (%d direct, %d transitive)", direct, deps-direct)
		}
		text += ": " + names(shipped, 4) + "."
		switch {
		case kexRisk > 0:
			n := strconv.Itoa(kexRisk)
			if unknownHalves {
				n = "At least " + n
			}
			verb, it := "occur", "They are"
			if kexRisk == 1 && !unknownHalves {
				verb, it = "occurs", "It is"
			}
			text += fmt.Sprintf(" %s %s on paths involving classical key exchange or encryption. %s not known to be breakable by quantum computers today; long-lived traffic may face “harvest now, decrypt later” exposure.", n, verb, it)
		case kexKnown && !unknownHalves:
			text += " None involve classical key exchange or encryption; the remaining migration work is signatures, which has a later deadline."
		}
		lines := wrap("Yes. "+text, W-2)
		lines[0] = yes + strings.TrimPrefix(lines[0], "Yes.")
		for _, l := range lines {
			fmt.Fprintln(w, "  "+l)
		}
		fmt.Fprintln(w)
		printFindings(w, shipped, p, W)
		if len(notShipped) > 0 {
			fmt.Fprintln(w)
			para(w, "  ", "Not shipped (tests or development tooling only): "+names(notShipped, 12)+".", W)
		}
	case len(notShipped) > 0:
		lines := wrap("Not in what ships. Classical crypto appears only in tests or development tooling: "+names(notShipped, 12)+".", W-2)
		lines[0] = p.green("Not in what ships.") + strings.TrimPrefix(lines[0], "Not in what ships.")
		for _, l := range lines {
			fmt.Fprintln(w, "  "+l)
		}
	case c == nil && r.Summary.Public > 0:
		lines := wrap(fmt.Sprintf("Not known yet. Nothing found in what was checked here (this repo's code and runtimes), but the %d public packages are checked by comparing them with pqindex.dev, which was not done.", r.Summary.Public), W-2)
		lines[0] = p.amber("Not known yet.") + strings.TrimPrefix(lines[0], "Not known yet.")
		for _, l := range lines {
			fmt.Fprintln(w, "  "+l)
		}
	default:
		lines := wrap("No. No public-key crypto found in this repo's code or in the dependencies the index has checked.", W-2)
		lines[0] = p.green("No.") + strings.TrimPrefix(lines[0], "No.")
		for _, l := range lines {
			fmt.Fprintln(w, "  "+l)
		}
	}

	// what did we verify?
	h2("what did we verify?")
	level, why := confidence(r.Coverage)
	col := map[string]func(string) string{"high": p.green, "medium": p.amber, "low": p.red}[level]
	lines := wrap("confidence "+level+" "+why, W-2)
	lines[0] = col("confidence "+level) + strings.TrimPrefix(lines[0], "confidence "+level)
	for _, l := range lines {
		fmt.Fprintln(w, "  "+l)
	}
	var cov strings.Builder
	printCoverage(&cov, r.Coverage)
	for _, l := range strings.Split(strings.TrimRight(cov.String(), "\n"), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			bullet(w, l, W, p.dim)
		}
	}
	switch {
	case c != nil:
		line := fmt.Sprintf("compared with pqindex.dev: %d of %d public packages are in the index", c.Known, c.Total)
		if c.Unknown > 0 {
			line += fmt.Sprintf("; the other %d are queued to be checked", c.Unknown)
		}
		if c.RepoQueued {
			line += "; the repo is queued to be scanned for the index"
		}
		bullet(w, line, W, p.dim)
	case r.Summary.Public > 0:
		bullet(w, fmt.Sprintf("%d public packages were not compared with pqindex.dev (%s), so their status is not shown here", r.Summary.Public, notCompared), W, p.amber)
	}
	var unscanned []string
	for _, x := range r.Packages {
		if x.Visibility == "private" && x.Status == "unknown" {
			unscanned = append(unscanned, x.Name+" ("+x.Ecosystem+")")
		}
	}
	if len(unscanned) > 0 {
		bullet(w, fmt.Sprintf("%d private package%s had no local source to scan: %s", len(unscanned), plural(len(unscanned)), strings.Join(unscanned, ", ")), W, p.dim)
	}
	if len(r.Symmetric) > 0 {
		var parts []string
		for _, k := range []string{"AES-128", "3DES", "DES", "RC4"} {
			if v := r.Symmetric[k]; v != nil {
				parts = append(parts, fmt.Sprintf("%s in %d places", k, v.Places))
			}
		}
		bullet(w, "symmetric ciphers (a note, not the status): "+strings.Join(parts, ", "), W, p.dim)
	}

	// what should we do now?
	h2("what should we do now?")
	var todo []string
	pick := func(keep func(finding) bool) (out []finding) {
		for _, f := range shipped {
			if keep(f) {
				out = append(out, f)
			}
		}
		return out
	}
	if x := pick(func(f finding) bool { return f.kind == "code" }); len(x) > 0 {
		todo = append(todo, "Fix our own code first, it is fully in our control: "+names(x, 6)+".")
	}
	if x := pick(func(f finding) bool { return f.kind != "code" && f.since }); len(x) > 0 {
		todo = append(todo, "Switch on or upgrade where a post-quantum option already exists: "+names(x, 6)+".")
	}
	if x := pick(func(f finding) bool { return f.kind != "code" && !f.since && f.status == "vulnerable" }); len(x) > 0 {
		todo = append(todo, "Track the dependencies with no option yet, so you hear when they ship one (follow them on pqindex.dev): "+names(x, 6)+".")
	}
	for _, u := range undeclared {
		todo = append(todo, "Declare the runtime version so it can be checked. "+u+".")
	}
	if n := unlockedManifests(r.Coverage); n > 0 {
		todo = append(todo, fmt.Sprintf("Add lockfiles for %d manifest%s (pq-report.json lists them), so transitive dependencies are checked too.", n, plural(n)))
	}
	if c == nil && r.Summary.Public > 0 {
		todo = append(todo, "See your public packages' status: pqindex scan --compare (sends public package names and versions only).")
	}
	if len(todo) == 0 {
		fmt.Fprintln(w, "  Nothing to do.")
	}
	for i, t := range todo {
		ls := wrap(t, W-5)
		for j, l := range ls {
			if j == 0 {
				fmt.Fprintf(w, "  %d. %s\n", i+1, l)
			} else {
				fmt.Fprintf(w, "     %s\n", l)
			}
		}
	}

	// when will it be complete?
	h2("when will it be complete?")
	if len(shipped) > 0 {
		para(w, "  ", "Upgrades and switch-ons can be scheduled now. Classical-only dependencies wait on upstream: track them and their status on pqindex.dev updates when they ship an option.", W)
	} else {
		para(w, "  ", "Nothing to schedule. Scan again after dependency changes.", W)
	}

	fmt.Fprintln(w)
	for _, l := range wrap("Generated from a pattern-based scan of this repo and of the published code of the packages it uses. It identifies where classical public-key crypto sits; it does not test runtime reachability.", W) {
		fmt.Fprintln(w, p.dim(l))
	}
	fmt.Fprintf(w, "\nFull report (stays on this machine): %s\n", reportPath)
	fmt.Fprintf(w, "Shareable file:                      %s\n", uploadPath)
	fmt.Fprintln(w, p.dim("The shareable file holds public packages only — no private names, paths or evidence."))
}

// printFindings is the summary page's table: status, what, halves, next step. The line under each name says where it
// comes from; the next step wraps in its own column.
func printFindings(w io.Writer, fs []finding, p paint, W int) {
	nameW := 10
	for _, f := range fs {
		nameW = max(nameW, min(utf8.RuneCountInString(f.name), 30))
	}
	const statusW, halvesW = 9, 11
	nameW = max(nameW, 34-2-halvesW) // room for the line under the name
	leftW := nameW + 2 + halvesW
	nextW := max(24, W-2-statusW-2-leftW-2)
	if nextW < 30 { // narrow terminal: the next step goes under the row
		nextW = 0
	}
	fmt.Fprintf(w, "  %s  %s  %s\n", p.dim(pad("STATUS", statusW)), p.dim(pad("WHAT", nameW)+"  "+pad("HALVES", halvesW)), p.dim("NEXT STEP"))
	for i, f := range fs {
		if i > 0 {
			fmt.Fprintln(w)
		}
		hp, hc := p.halves(f.halves)
		left := []string{pad(f.name, nameW) + "  " + hc + strings.Repeat(" ", max(0, halvesW-utf8.RuneCountInString(hp)))}
		if utf8.RuneCountInString(f.name) > nameW {
			left = []string{f.name, strings.Repeat(" ", nameW) + "  " + hc + strings.Repeat(" ", max(0, halvesW-utf8.RuneCountInString(hp)))}
		}
		for _, l := range wrap(f.where, leftW) {
			left = append(left, p.dim(pad(l, leftW)))
		}
		var right []string
		if nextW > 0 {
			right = wrap(f.next, nextW)
		}
		for i := 0; i < max(len(left), len(right)); i++ {
			st := strings.Repeat(" ", statusW)
			if i == 0 {
				st = p.status(f.status) + strings.Repeat(" ", statusW-utf8.RuneCountInString(statusLabel[f.status]))
			}
			l := strings.Repeat(" ", leftW)
			if i < len(left) {
				l = left[i]
			}
			r := ""
			if i < len(right) {
				r = right[i]
			}
			fmt.Fprintln(w, strings.TrimRight("  "+st+"  "+l+"  "+r, " "))
		}
		if nextW == 0 {
			for _, l := range wrap("next: "+f.next, W-statusW-4) {
				fmt.Fprintln(w, strings.Repeat(" ", statusW+4)+l)
			}
		}
	}
}

func unlockedManifests(c Coverage) int {
	n := 0
	for _, e := range c.Ecosystems {
		n += max(0, e.Manifests-e.Locked-e.Resolved)
	}
	return n
}

// confidence is the summary page's inventory confidence: how much of the dependency tree and the code was read.
func confidence(c Coverage) (level, why string) {
	manifests, locked := 0, 0
	for _, e := range c.Ecosystems {
		manifests += e.Manifests
		locked += e.Locked + e.Resolved
	}
	var gaps []string
	if n := manifests - locked; n > 0 {
		gaps = append(gaps, fmt.Sprintf("%d of %d manifests have no lockfile, so some transitive dependencies may be missing", n, manifests))
	}
	if n := len(c.Unsupported); n > 0 {
		gaps = append(gaps, fmt.Sprintf("%d dependency file%s in formats not read yet", n, plural(n)))
	}
	if n := c.Source.SkippedTotal(); n > 0 {
		gaps = append(gaps, fmt.Sprintf("%s code files not read", thousands(n)))
	}
	switch {
	case len(gaps) == 0 && manifests > 0:
		return "high", "Full dependency tree resolved from lockfiles."
	case len(gaps) == 0:
		return "high", "No dependency manifests; the code was read."
	case manifests > 0 && locked == 0:
		return "low", strings.Join(gaps, "; ") + "."
	}
	return "medium", strings.Join(gaps, "; ") + "."
}
