package main

import "strings"

// CatalogTarget is one release of a library with a stated meaning, beside its pq_since. A library can fix a CVE,
// become able to negotiate post-quantum key exchange and turn it on by default in different releases, each possibly
// only with one crypto backend (provider). The meanings: cve_fix | pqc_capability | runtime_default.
type CatalogTarget struct {
	Version  string `json:"version"`
	Meaning  string `json:"meaning"`
	Provider string `json:"provider,omitempty"`
	Source   string `json:"source,omitempty"`
}

var targetMeaning = map[string]string{
	"cve_fix":         "fixes a CVE",
	"pqc_capability":  "can negotiate post-quantum key exchange",
	"runtime_default": "uses post-quantum key exchange by default",
}

// targetNotes says which of an entry's targets the decided version is below, for the reason line.
func targetNotes(e *CatalogEntry, version string) string {
	if version == "" || extractVersion(version) == "" {
		return ""
	}
	var below []string
	for _, t := range e.Targets {
		if t.Meaning == "cve_fix" && belowSince(version, t.Version) {
			below = append(below, "below "+t.Version+", which "+targetMeaning[t.Meaning])
		}
	}
	return strings.Join(below, "; ")
}

// rangeFor parses a declared version requirement in its ecosystem's syntax. ok is false for an ecosystem whose
// declarations are exact pins (or unknown), and for a requirement that does not parse.
func rangeFor(ecosystem, spec string) (verRange, bool) {
	switch ecosystem {
	case "npm":
		return npmRange(spec)
	case "cargo":
		return cargoRange(spec)
	case "packagist":
		return composerRange(spec)
	case "pub":
		return pubRange(spec)
	}
	return nil, false
}

// rangeAdmitsAtLeast reports whether a declared range allows some version at or above target: then a build may
// already resolve a release past the threshold, and "below" is not proven. Probes the target itself and every
// bound above it, which covers the comparator sets semver ranges are made of.
func rangeAdmitsAtLeast(r verRange, target string) bool {
	for _, set := range r {
		probes := []string{target}
		for _, c := range set {
			if compareVersions(c.v, target) > 0 {
				probes = append(probes, c.v)
			}
		}
		for _, p := range probes {
			ok := true
			for _, c := range set {
				if !c.allows(p) {
					ok = false
					break
				}
			}
			if ok {
				return true
			}
		}
	}
	return false
}
