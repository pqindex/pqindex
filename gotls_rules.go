package main

import "strings"

// Each Go TLS check has a stable rule id, so a cited setting can be compared between scans.

// goTLSVerifiedThrough is the latest Go release whose GODEBUG history these checks were verified against. A go line
// above it may run under defaults a later release changed, so the result is unconfirmed until they are re-verified.
const goTLSVerifiedThrough = "1.28"

// goRSAKexRemoved is the Go release that removed the tlsrsakex setting: from it on, tlsrsakex=1 does nothing.
const goRSAKexRemoved = "1.27"

type goTLSRule struct{ id, severity, ref string }

var (
	ruleGodebugOff  = goTLSRule{"c8ed4728e8", "high", "https://go.dev/doc/godebug#go-124"}
	ruleCurvesOff   = goTLSRule{"7b2df0fef9", "high", "https://pkg.go.dev/crypto/tls#Config"}
	ruleRSAKex      = goTLSRule{"db2e6ee68c", "medium", "https://go.dev/doc/godebug#go-122"}
	ruleRSANames    = goTLSRule{"1417f943b1", "low", "https://pkg.go.dev/crypto/tls#Config"}
	ruleOldGoLine   = goTLSRule{"88ff082079", "medium", "https://go.dev/ref/mod#go-mod-file-go"}
	ruleUntied      = goTLSRule{"cc4608ef6c", "low", "https://go.dev/ref/mod#go-mod-file-godebug"}
	ruleCurvesCheck = goTLSRule{"167d98676c", "low", "https://pkg.go.dev/crypto/tls#Config"}
	ruleUnverified  = goTLSRule{"7b9dbb4cdf", "low", "https://go.dev/doc/godebug"}
	ruleSetenv      = goTLSRule{"4e1b9a6d27", "low", "https://pkg.go.dev/os#Setenv"}
)

// ruleFor names the rule a cited setting falls under, from what it is.
func ruleFor(x TLSSetting) goTLSRule {
	w := x.What
	switch x.Kind {
	case "off":
		switch {
		case strings.HasPrefix(w, "go ") || strings.HasPrefix(w, "no go line"):
			return ruleOldGoLine
		case strings.HasPrefix(w, "CurvePreferences"):
			return ruleCurvesOff
		}
		return ruleGodebugOff
	case "rsa":
		return ruleRSAKex
	}
	switch {
	case strings.HasPrefix(w, "RSA cipher suite"):
		return ruleRSANames
	case strings.HasPrefix(w, "GODEBUG set by the program"):
		return ruleSetenv
	case strings.HasPrefix(w, "CurvePreferences"):
		return ruleCurvesCheck
	case strings.HasPrefix(w, "go line above"):
		return ruleUnverified
	}
	return ruleUntied
}

// withRule stamps a setting with its rule id, severity and reference.
func withRule(x TLSSetting) TLSSetting {
	r := ruleFor(x)
	x.Rule, x.Severity, x.Ref = r.id, r.severity, r.ref
	return x
}

// nextRelease is the Go release after r: "1.28" → "1.29".
func nextRelease(r string) string {
	major, minor, _ := strings.Cut(r, ".")
	return major + "." + itoa(atoiSafe(minor)+1)
}

func atoiSafe(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			break
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// goAtLeast reports whether a go line or go1.N value is at least the release given.
func goAtLeast(v, release string) bool {
	return v != "" && !belowSince(strings.TrimPrefix(v, "go"), release)
}
