package main

import (
	"regexp"
	"strconv"
	"strings"
)

var versionNum = regexp.MustCompile(`\d+(?:\.\d+)*`)

// extractVersion pulls the first dotted number out of a version or range ("^9.0.2" → "9.0.2", "go1.22.5" → "1.22.5").
func extractVersion(s string) string {
	return versionNum.FindString(s)
}

// compareVersions compares dotted numeric versions; missing parts count as 0. It returns -1, 0 or 1.
func compareVersions(a, b string) int {
	pa, pb := strings.Split(extractVersion(a), "."), strings.Split(extractVersion(b), ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x < y {
			return -1
		}
		if x > y {
			return 1
		}
	}
	return 0
}

// belowVersion reports whether version is known and lower than since.
func belowVersion(version, since string) bool {
	if extractVersion(version) == "" || extractVersion(since) == "" {
		return false
	}
	return compareVersions(version, since) < 0
}

// belowSince is belowVersion for thresholds that differ per release line: since may be "22.20.0 || 24.5.0".
// A version meets it at or above the threshold of its own major line, or in a major line after every threshold;
// a line between thresholds (23.x) does not. A bare major version ("22": a floating Docker tag or .nvmrc) is
// the newest release of that line, so it meets that line's threshold.
func belowSince(version, since string) bool {
	v := extractVersion(version)
	if v == "" || extractVersion(since) == "" {
		return false
	}
	var alts []string
	for _, a := range strings.Split(since, "||") {
		if x := extractVersion(a); x != "" {
			alts = append(alts, x)
		}
	}
	major := func(s string) int { n, _ := strconv.Atoi(strings.SplitN(s, ".", 2)[0]); return n }
	floating := !strings.Contains(v, ".")
	maxMajor := 0
	for _, t := range alts {
		if major(t) == major(v) {
			return !floating && compareVersions(v, t) < 0
		}
		maxMajor = max(maxMajor, major(t))
	}
	if len(alts) == 1 {
		return compareVersions(v, alts[0]) < 0
	}
	return major(v) < maxMajor
}
