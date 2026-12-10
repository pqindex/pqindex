package main

// Compare: the scan ends by offering to compare the public package list with pqindex.dev, which answers with each
// package's status. It sends what pq-public.json holds (public package names and versions, and inventory counts)
// and nothing else: no code, no paths, no private packages, no repo name. When the repo is public (anyone can read
// it without signing in), its URL goes too, so the index can scan it; a private repo's is never sent. Nothing is
// sent without a yes (or --compare).

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"text/tabwriter"
	"time"
)

// compareURL is where lists are compared; PQINDEX_COMPARE_URL points it elsewhere (tests, a local copy).
func compareURL() string {
	if u := strings.TrimSpace(os.Getenv("PQINDEX_COMPARE_URL")); u != "" {
		return u
	}
	return "https://pqindex.dev/api/compare"
}

type compareRequest struct {
	*UploadFile
	RepoURL string `json:"repo_url,omitempty"`
}

type compareResult struct {
	Total     int            `json:"total"`
	Known     int            `json:"known"`
	Unknown   int            `json:"unknown"`
	ByStatus  map[string]int `json:"by_status"`
	Attention []struct {
		Ecosystem  string `json:"ecosystem"`
		Name       string `json:"name"`
		Version    string `json:"version"`
		Status     string `json:"status"`
		PQSince    string `json:"pq_since"`
		BelowSince bool   `json:"below_since"`
		URL        string `json:"url"`
	} `json:"attention"`
	// Packages whose key exchange follows the runtime: settled here, from the runtime this repo declares.
	Runtime []struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"runtime"`
	Queued     int    `json:"queued"`
	RepoQueued bool   `json:"repo_queued"`
	Latest     string `json:"latest"`
}

func compare(u *UploadFile, repoURL string) (*compareResult, error) {
	body := *u
	body.RepoName = "" // never sent: a repo's name can be private
	b, err := json.Marshal(compareRequest{UploadFile: &body, RepoURL: repoURL})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest("POST", compareURL(), bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "pqindex/"+version)
	resp, err := (&http.Client{Timeout: 60 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(data, &e)
		if e.Error == "" {
			e.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		return nil, fmt.Errorf("%s", e.Error)
	}
	var r compareResult
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, err
	}
	latestSeen = r.Latest
	return &r, nil
}

// runtimeVerdict says, for an ecosystem, what the repo's runtime does for TLS key exchange: the status
// ("vulnerable" for classical, "pq-ready" or "partial" for hybrid, "unknown") and why.
type runtimeVerdict func(ecosystem string) (status, reason string)

func printCompare(w io.Writer, r *compareResult, verdict runtimeVerdict) {
	st := r.ByStatus
	fmt.Fprintf(w, "\nCompared with pqindex.dev: %d public packages, %d in the index\n", r.Total, r.Known)
	fmt.Fprintf(w, "  %d RSA/ECC · %d PQ available · %d partial · %d PQ-ready · %d follow the runtime · %d none found · %d no public-key crypto\n",
		st["vulnerable"], st["pq-optional"], st["partial"], st["pq-ready"], st["follows-runtime"], st["none-found"], st["clean"])
	printRuntime(w, r, verdict)
	if len(r.Attention) > 0 {
		fmt.Fprintln(w)
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		hasSince := false
		for _, a := range r.Attention {
			hasSince = hasSince || a.PQSince != ""
		}
		if hasSince {
			fmt.Fprintln(tw, "STATUS\tECO\tPACKAGE\tPOST-QUANTUM FROM")
		} else {
			fmt.Fprintln(tw, "STATUS\tECO\tPACKAGE")
		}
		for _, a := range r.Attention {
			pkg := a.Name
			if a.Version != "" {
				pkg += "@" + a.Version
			}
			since := a.PQSince
			if since != "" && a.BelowSince {
				since += " (upgrade)"
			}
			if hasSince {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", statusLabel[a.Status], a.Ecosystem, pkg, since)
			} else {
				fmt.Fprintf(tw, "%s\t%s\t%s\n", statusLabel[a.Status], a.Ecosystem, pkg)
			}
		}
		tw.Flush()
	}
	if r.Unknown > 0 {
		fmt.Fprintf(w, "  %d not in the index yet; they are queued to be checked.\n", r.Unknown)
	}
	if r.RepoQueued {
		fmt.Fprintln(w, "  The repo is queued to be scanned for the index.")
	}
}

// printRuntime settles the packages that follow the runtime: per ecosystem, the runtime this repo declares decides.
func printRuntime(w io.Writer, r *compareResult, verdict runtimeVerdict) {
	if len(r.Runtime) == 0 || verdict == nil {
		return
	}
	count, order := map[string]int{}, []string{}
	for _, p := range r.Runtime {
		if count[p.Ecosystem] == 0 {
			order = append(order, p.Ecosystem)
		}
		count[p.Ecosystem]++
	}
	fmt.Fprintf(w, "\n%d packages have no public-key crypto of their own but connect over TLS, so their key exchange is your runtime's:\n", len(r.Runtime))
	for _, eco := range order {
		status, reason := verdict(eco)
		mark := "?"
		switch status {
		case "vulnerable":
			mark = "✗ classical:"
		case "pq-ready", "partial":
			mark = "✓ hybrid:"
		}
		fmt.Fprintf(w, "  %s (%d)  %s %s\n", eco, count[eco], mark, reason)
	}
}

// ask asks a yes/no question on the terminal; anything but y or yes is no.
func ask(in *bufio.Reader, w io.Writer, q string) bool {
	fmt.Fprint(w, q+" [y/N] ")
	line, _ := in.ReadString('\n')
	a := strings.ToLower(strings.TrimSpace(line))
	return a == "y" || a == "yes"
}

// interactive: is someone at a terminal to answer? /dev/null is a character device too, so it is ruled out by name.
func interactive() bool {
	fi, err := os.Stdin.Stat()
	if err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	if null, err := os.Stat(os.DevNull); err == nil && os.SameFile(fi, null) {
		return false
	}
	return true
}

// publicRepo: can anyone read the repo without signing in? Asked of the code host itself (the git smart-HTTP
// endpoint answers 200 for a public repo, 401 or 404 for a private one), so a private repo's name reaches no one new.
func publicRepo(url string) bool {
	req, err := http.NewRequest("GET", url+".git/info/refs?service=git-upload-pack", nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", "pqindex/"+version)
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == 200
}

// originURL is the repo's public address from .git/config (origin), when it is on GitHub, GitLab or Bitbucket.
var remoteRe = regexp.MustCompile(`^(?:https://(?:[^@/]+@)?|git@|ssh://git@)(github\.com|gitlab\.com|bitbucket\.org)[:/]([A-Za-z0-9._/-]+?)(?:\.git)?/?$`)

func originURL(root string) string {
	f, err := os.Open(filepath.Join(root, ".git", "config"))
	if err != nil {
		return ""
	}
	defer f.Close()
	sc, inOrigin := bufio.NewScanner(f), false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "[") {
			inOrigin = line == `[remote "origin"]`
			continue
		}
		if k, v, ok := strings.Cut(line, "="); inOrigin && ok && strings.TrimSpace(k) == "url" {
			if m := remoteRe.FindStringSubmatch(strings.TrimSpace(v)); m != nil {
				return "https://" + m[1] + "/" + m[2]
			}
		}
	}
	return ""
}
