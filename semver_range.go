package main

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// Version ranges for the registry resolvers (npm, Cargo, Composer, pub): each manifest syntax is parsed into
// alternatives (OR) of comparator sets (AND) over dotted numeric versions, compared with compareVersions. A
// pre-release or build suffix on a bound is dropped (">=1.0.0-rc.1" is read as ">=1.0.0"), and a pre-release
// candidate is compared as its release version: both are approximations.

type verCmp struct{ op, v string } // op: = != < <= > >=

type verRange [][]verCmp

var anyVersion = verRange{{}}

func (c verCmp) allows(v string) bool {
	d := compareVersions(v, c.v)
	switch c.op {
	case "=":
		return d == 0
	case "!=":
		return d != 0
	case "<":
		return d < 0
	case "<=":
		return d <= 0
	case ">":
		return d > 0
	case ">=":
		return d >= 0
	}
	return false
}

func (r verRange) allows(v string) bool {
	for _, set := range r {
		ok := true
		for _, c := range set {
			if !c.allows(v) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// rangeDialect holds where the manifest syntaxes differ.
type rangeDialect struct {
	bare          string // operator for a version without one: "" (exact, or an x-range when partial), "^" (Cargo)
	partialExact  bool   // "1.2" means exactly 1.2.0 (Composer, pub), not 1.2.x (npm, Cargo)
	composerTilde bool   // "~1.2" means >=1.2 <2.0: the last given part may rise (Composer)
	pubCaret      bool   // "^0.0.3" means <0.1.0 (pub), not <0.0.4
}

var (
	npmDialect      = rangeDialect{}
	cargoDialect    = rangeDialect{bare: "^"}
	composerDialect = rangeDialect{partialExact: true, composerTilde: true}
	pubDialect      = rangeDialect{partialExact: true, pubCaret: true}
)

var partialVer = regexp.MustCompile(`^[vV]?([0-9xX*]+(?:\.[0-9xX*]+)*)(.*)$`)

// parsePartial reads "1.2.3", "1.2", "1.x", "v2.*", "1.0.0-beta.1+b5" into its numeric parts up to the first
// wildcard. wild reports a wildcard; ok is false for anything else.
func parsePartial(s string) (parts []int, wild, ok bool) {
	m := partialVer.FindStringSubmatch(s)
	if m == nil || m[2] != "" && !strings.ContainsAny(m[2][:1], "-+") && !unicode.IsLetter(rune(m[2][0])) {
		return nil, false, false
	}
	for _, p := range strings.Split(m[1], ".") {
		if p == "x" || p == "X" || p == "*" {
			return parts, true, true
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, false, false
		}
		parts = append(parts, n)
	}
	return parts, false, true
}

func joinVer(p []int) string {
	s := make([]string, len(p))
	for i, n := range p {
		s[i] = strconv.Itoa(n)
	}
	return strings.Join(s, ".")
}

// bumpVer is the first version past every version that starts with p[:i+1]: bumpVer([1 2 3], 1) = "1.3".
func bumpVer(p []int, i int) string {
	q := append([]int(nil), p[:i+1]...)
	q[i]++
	return joinVer(q)
}

var opPrefixes = []string{"<=", ">=", "<>", "!=", "==", "~>", "<", ">", "=", "~", "^"}

// parseCmpToken expands one comparator ("^1.2", "~1", ">=2.0", "1.x", "<3") into the comparators it stands for.
func parseCmpToken(tok string, d rangeDialect) ([]verCmp, bool) {
	op := ""
	for _, o := range opPrefixes {
		if strings.HasPrefix(tok, o) {
			op = o
			break
		}
	}
	rest := strings.TrimSpace(tok[len(op):])
	switch op {
	case "==":
		op = "="
	case "<>":
		op = "!="
	case "~>":
		op = "~"
	case "":
		op = d.bare
	}
	if rest == "" && op == "" {
		return nil, false
	}
	p, wild, ok := parsePartial(rest)
	if !ok {
		return nil, false
	}
	n := len(p)
	partial := wild || (!d.partialExact && n < 3)
	none := []verCmp{{"<", "0"}} // a range nothing satisfies
	switch op {
	case "", "=":
		if n == 0 {
			return []verCmp{}, true
		}
		if !partial {
			return []verCmp{{"=", joinVer(p)}}, true
		}
		return []verCmp{{">=", joinVer(p)}, {"<", bumpVer(p, n-1)}}, true
	case "!=":
		if n == 0 {
			return none, true
		}
		return []verCmp{{"!=", joinVer(p)}}, true // "!=1.*" is read as "!=1"
	case ">":
		if n == 0 {
			return none, true
		}
		if partial {
			return []verCmp{{">=", bumpVer(p, n-1)}}, true
		}
		return []verCmp{{">", joinVer(p)}}, true
	case ">=":
		if n == 0 {
			return []verCmp{}, true
		}
		return []verCmp{{">=", joinVer(p)}}, true
	case "<":
		if n == 0 {
			return none, true
		}
		return []verCmp{{"<", joinVer(p)}}, true
	case "<=":
		if n == 0 {
			return []verCmp{}, true
		}
		if partial {
			return []verCmp{{"<", bumpVer(p, n-1)}}, true
		}
		return []verCmp{{"<=", joinVer(p)}}, true
	case "~":
		if n == 0 {
			return []verCmp{}, true
		}
		i := 1
		if n == 1 {
			i = 0
		} else if d.composerTilde && !wild {
			i = n - 2
		}
		return []verCmp{{">=", joinVer(p)}, {"<", bumpVer(p, i)}}, true
	case "^":
		if n == 0 {
			return []verCmp{}, true
		}
		i := n - 1
		for j, x := range p {
			if x != 0 {
				i = j
				break
			}
		}
		if d.pubCaret {
			i = 0
			if p[0] == 0 {
				i = min(1, n-1)
			}
		}
		return []verCmp{{">=", joinVer(p)}, {"<", bumpVer(p, i)}}, true
	}
	return nil, false
}

var opSpace = regexp.MustCompile(`(<=|>=|<>|!=|==|~>|<|>|=|~|\^)\s+`)

// hyphenRange reads "1.2 - 2.3.4": >=1.2 and <=2.3.4, or <2.4 when the upper bound is partial.
func hyphenRange(lo, hi string) ([]verCmp, bool) {
	a, _, ok1 := parsePartial(strings.TrimSpace(lo))
	b, wild, ok2 := parsePartial(strings.TrimSpace(hi))
	if !ok1 || !ok2 {
		return nil, false
	}
	set := []verCmp{}
	if len(a) > 0 {
		set = append(set, verCmp{">=", joinVer(a)})
	}
	switch {
	case len(b) == 0:
	case wild || len(b) < 3: // Composer too: "1.0 - 2.0" is <2.1
		set = append(set, verCmp{"<", bumpVer(b, len(b)-1)})
	default:
		set = append(set, verCmp{"<=", joinVer(b)})
	}
	return set, true
}

// parseRangeSet reads one alternative: whitespace- or comma-separated comparators, or a hyphen range.
func parseRangeSet(alt string, d rangeDialect, comma bool) ([]verCmp, bool) {
	alt = strings.TrimSpace(alt)
	if lo, hi, ok := strings.Cut(alt, " - "); ok {
		return hyphenRange(lo, hi)
	}
	alt = opSpace.ReplaceAllString(alt, "$1")
	if comma {
		alt = strings.ReplaceAll(alt, ",", " ")
	}
	set := []verCmp{}
	for _, tok := range strings.Fields(alt) {
		c, ok := parseCmpToken(tok, d)
		if !ok {
			return nil, false
		}
		set = append(set, c...)
	}
	return set, true
}

// npmRange parses an npm semver range: "^1.2.3", "~1.2", "1.x", ">=1 <2", "1.2 - 2", "^1 || ^2", "*", "".
func npmRange(spec string) (verRange, bool) {
	spec = strings.TrimSpace(spec)
	if spec == "" || spec == "*" || spec == "x" || spec == "X" {
		return anyVersion, true
	}
	var r verRange
	for _, alt := range strings.Split(spec, "||") {
		set, ok := parseRangeSet(alt, npmDialect, false)
		if !ok {
			return nil, false
		}
		r = append(r, set)
	}
	return r, true
}

// cargoRange parses a Cargo requirement: comma-separated comparators, a bare version meaning ^.
func cargoRange(spec string) (verRange, bool) {
	spec = strings.TrimSpace(spec)
	if spec == "" || spec == "*" {
		return anyVersion, true
	}
	set := []verCmp{}
	for _, tok := range strings.Split(spec, ",") {
		c, ok := parseCmpToken(opSpace.ReplaceAllString(strings.TrimSpace(tok), "$1"), cargoDialect)
		if !ok {
			return nil, false
		}
		set = append(set, c...)
	}
	return verRange{set}, true
}

var (
	composerStability = regexp.MustCompile(`(?i)@(dev|alpha|beta|rc|stable)\b`)
	composerXDev      = regexp.MustCompile(`(?i)\.x-dev\b`)
	composerDevSuffix = regexp.MustCompile(`(?i)-dev\b`)
)

// composerRange parses a Composer constraint: "^1.2", "~1.2", "1.0.*", ">=1.0 <2.0", ">=1.0,<2.0", "^1 || ^2",
// "1.0 - 2.0", "1.2.3" (exact), "2.x-dev" (a branch alias, read as 2.x). Stability flags are ignored; a dev-branch
// constraint ("dev-main") does not parse.
func composerRange(spec string) (verRange, bool) {
	spec = strings.TrimSpace(composerStability.ReplaceAllString(spec, ""))
	if spec == "" || spec == "*" {
		return anyVersion, true
	}
	spec = strings.ReplaceAll(strings.ReplaceAll(spec, "||", "|"), "|", "||")
	var r verRange
	for _, alt := range strings.Split(spec, "||") {
		alt = composerDevSuffix.ReplaceAllString(composerXDev.ReplaceAllString(alt, ".x"), "")
		set, ok := parseRangeSet(alt, composerDialect, true)
		if !ok {
			return nil, false
		}
		r = append(r, set)
	}
	return r, true
}

// pubRange parses a pub constraint: "any", "^1.2.3", ">=1.0.0 <2.0.0", "1.2.3" (exact).
func pubRange(spec string) (verRange, bool) {
	spec = strings.Trim(strings.TrimSpace(spec), `"'`)
	if spec == "" || spec == "any" {
		return anyVersion, true
	}
	set, ok := parseRangeSet(spec, pubDialect, false)
	if !ok {
		return nil, false
	}
	return verRange{set}, true
}

// semverStable: no pre-release part ("1.2.3", "1.2.3+build"; not "1.2.3-rc.1").
func semverStable(v string) bool {
	v, _, _ = strings.Cut(v, "+")
	return !strings.Contains(v, "-")
}

// pickHighest returns the highest of vs that r allows and preferred accepts; failing that the highest r allows.
// Pre-releases (stable false) are considered only when no stable version fits. "" when none fits.
func pickHighest(vs []string, r verRange, stable func(string) bool, preferred func(string) bool) string {
	sorted := append([]string(nil), vs...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if c := compareVersions(sorted[i], sorted[j]); c != 0 {
			return c > 0
		}
		return stable(sorted[i]) && !stable(sorted[j])
	})
	for _, wantStable := range []bool{true, false} {
		best := ""
		for _, v := range sorted {
			if wantStable && !stable(v) || !r.allows(v) {
				continue
			}
			if preferred == nil || preferred(v) {
				return v
			}
			if best == "" {
				best = v
			}
		}
		if best != "" {
			return best
		}
	}
	return ""
}
