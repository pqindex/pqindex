package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

// A scan target can be a repo address instead of a folder: pqindex clones it (latest commit only) into a
// temporary folder, scans that, and deletes it. Cloning is left to the person's own git, so a private repo
// works whenever their git can reach it (SSH keys, credential helper), and nothing new is asked for.

var (
	scpRemoteRe  = regexp.MustCompile(`^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+:[A-Za-z0-9._~/-]+$`)                   // git@github.com:owner/repo.git
	bareRemoteRe = regexp.MustCompile(`^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+/[A-Za-z0-9._~-]+/[A-Za-z0-9._~/-]+$`) // github.com/owner/repo
)

// remoteTarget returns the clone URL when target names a remote repo rather than a local folder.
// An existing folder always wins, so a folder called github.com/x/y is still scanned as a folder.
func remoteTarget(target string) (string, bool) {
	if strings.HasPrefix(target, "-") {
		return "", false
	}
	if _, err := os.Stat(target); err == nil {
		return "", false
	}
	lower := strings.ToLower(target)
	switch {
	case strings.HasPrefix(lower, "https://"), strings.HasPrefix(lower, "ssh://"):
		return strings.TrimSuffix(target, "/"), true
	case strings.HasPrefix(lower, "http://"): // the code hosts all redirect to HTTPS; ask for it directly
		return "https://" + strings.TrimSuffix(target[len("http://"):], "/"), true
	case scpRemoteRe.MatchString(target):
		return target, true
	case bareRemoteRe.MatchString(target):
		return "https://" + strings.TrimSuffix(target, "/"), true
	}
	return "", false
}

// repoName is the last path segment of a repo address, without .git: the folder name the report shows.
func repoName(url string) string {
	url = strings.TrimSuffix(strings.TrimSuffix(url, "/"), ".git")
	if i := strings.LastIndexAny(url, "/:"); i >= 0 {
		url = url[i+1:]
	}
	if url == "" || url == "." || url == ".." {
		return "repo"
	}
	return url
}

// cloneRemote makes a shallow clone of url in a new temporary folder and returns the checkout and a cleanup
// function, which also runs if the person presses Ctrl-C mid-scan. The repo is untrusted: no submodules, no
// symlinks written to disk, no local-file or ext:: transports, no fsmonitor; git never runs the repo's code.
func cloneRemote(url string, stderr io.Writer) (string, func(), error) {
	if _, err := exec.LookPath("git"); err != nil {
		return "", nil, fmt.Errorf("scanning a repo by its address needs git on your PATH; or clone it yourself and scan the folder")
	}
	tmp, err := os.MkdirTemp("", "pqindex-")
	if err != nil {
		return "", nil, err
	}
	dir := filepath.Join(tmp, repoName(url))
	cleanup := func() { os.RemoveAll(tmp) }

	interrupted := make(chan os.Signal, 1)
	signal.Notify(interrupted, os.Interrupt, syscall.SIGTERM)
	go func() {
		if _, ok := <-interrupted; ok {
			cleanup()
			os.Exit(130)
		}
	}()
	finish := func() {
		signal.Stop(interrupted)
		close(interrupted)
		cleanup()
	}

	fmt.Fprintf(stderr, "Cloning %s (latest commit only)…\n", url)
	// #nosec G204 -- fixed git arguments; the URL follows "--" and file/ext protocols, symlinks and submodules are off.
	cmd := exec.Command("git",
		"-c", "core.symlinks=false",
		"-c", "core.fsmonitor=false",
		"-c", "protocol.file.allow=never",
		"-c", "protocol.ext.allow=never",
		"-c", "submodule.recurse=false",
		"clone", "--depth", "1", "--single-branch", "--no-tags", "--quiet", "--", url, dir)
	cmd.Stdout, cmd.Stderr = stderr, stderr
	cmd.Env = append(os.Environ(), "GIT_LFS_SKIP_SMUDGE=1")
	if !interactive() {
		cmd.Env = append(cmd.Env, "GIT_TERMINAL_PROMPT=0", "GIT_SSH_COMMAND=ssh -o BatchMode=yes")
	}
	if err := cmd.Run(); err != nil {
		finish()
		return "", nil, fmt.Errorf("could not clone %s: %v (is the address right, and can your git reach it?)", url, err)
	}
	return dir, finish, nil
}
