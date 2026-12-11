package main

// Update notice. A compare answer carries latest: the newest released version (compare.go). When it differs from
// this binary's, the scan ends with one line on stderr naming it and where to get it. The scanner never replaces
// itself: a security tool that swaps its own binary is a supply-chain risk, so updating stays the reader's choice.
// Silent for dev builds, scans without a compare, and PQINDEX_NO_UPDATE=1.

import (
	"fmt"
	"io"
	"os"
)

const releasesURL = "https://github.com/pqindex/pqindex/releases"

var latestSeen string // from the compare answer

// updateNotice prints the notice when a different release is out; it reports whether it printed.
func updateNotice(w io.Writer) bool {
	if latestSeen == "" || latestSeen == version || version == "dev" || os.Getenv("PQINDEX_NO_UPDATE") != "" {
		return false
	}
	fmt.Fprintf(w, "pqindex %s is available (this is %s): %s\n", latestSeen, version, releasesURL)
	return true
}
