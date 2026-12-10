package main

import (
	"net"
	"net/url"
	"os"
	"path"
	"strings"
)

// matchGlob matches a --private pattern against a package name. "*" matches within one path element;
// a pattern ending in "/*" or "*" also matches everything below that prefix.
func matchGlob(pattern, name string) bool {
	if ok, _ := path.Match(pattern, name); ok {
		return true
	}
	if strings.HasSuffix(pattern, "*") {
		prefix := strings.TrimSuffix(pattern, "*")
		if !strings.ContainsAny(prefix, "*?[") && strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func matchAny(patterns []string, name string) (string, bool) {
	for _, p := range patterns {
		if matchGlob(p, name) {
			return p, true
		}
	}
	return "", false
}

// goPrivateMatch applies Go's GOPRIVATE rule: each glob matches a prefix of the module path with the same
// number of path elements.
func goPrivateMatch(globs, module string) bool {
	if globs == "" {
		return false
	}
	elems := strings.Split(module, "/")
	for _, g := range strings.Split(globs, ",") {
		g = strings.TrimSpace(g)
		if g == "" {
			continue
		}
		n := strings.Count(g, "/") + 1
		if n > len(elems) {
			continue
		}
		if ok, _ := path.Match(g, strings.Join(elems[:n], "/")); ok {
			return true
		}
	}
	return false
}

var publicGoHosts = map[string]bool{
	"github.com": true, "gitlab.com": true, "bitbucket.org": true, "golang.org": true,
	"google.golang.org": true, "gopkg.in": true, "go.uber.org": true, "go.opentelemetry.io": true,
	"k8s.io": true, "sigs.k8s.io": true, "cloud.google.com": true, "honnef.co": true, "filippo.io": true,
	"go.etcd.io": true, "go.mongodb.org": true, "gocloud.dev": true, "go.opencensus.io": true,
	"gorm.io": true, "mvdan.cc": true, "modernc.org": true, "lukechampine.com": true, "nhooyr.io": true,
	"go.temporal.io": true, "dario.cat": true, "gotest.tools": true, "rsc.io": true, "cel.dev": true,
	"buf.build": true, "connectrpc.com": true, "gvisor.dev": true, "tailscale.com": true,
	"helm.sh": true, "oras.land": true, "code.gitea.io": true, "codeberg.org": true, "git.sr.ht": true,
}

// goModulePrivacy decides whether a Go module is private, returning the reason.
func goModulePrivacy(module string) (bool, string) {
	for _, env := range []string{"GOPRIVATE", "GONOPROXY", "GONOSUMDB"} {
		if goPrivateMatch(os.Getenv(env), module) {
			return true, "matches " + env
		}
	}
	host := strings.SplitN(module, "/", 2)[0]
	if !strings.Contains(host, ".") {
		return true, "module path has no domain"
	}
	if publicGoHosts[host] {
		return false, ""
	}
	// Anything else resolves through proxy.golang.org unless it looks like an internal host.
	labels := strings.Split(host, ".")
	switch labels[len(labels)-1] {
	case "internal", "local", "corp", "lan", "intranet", "home", "localdomain", "invalid", "test", "example":
		return true, "module host " + host + " is an internal domain"
	}
	if net.ParseIP(host) != nil {
		return true, "module host is an IP address"
	}
	switch labels[0] {
	case "git", "gitlab", "github", "bitbucket", "gitea", "code", "scm", "source", "src", "repo", "repos", "vcs", "stash":
		return true, "module host " + host + " looks like a self-hosted code server"
	}
	return false, ""
}

func hostOf(raw string) string {
	raw = strings.TrimPrefix(raw, "git+")
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func originOf(raw string) string {
	raw = strings.TrimPrefix(raw, "git+")
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	return u.Scheme + "://" + u.Host
}

func isPublicNpmHost(h string) bool {
	return h == "registry.npmjs.org" || h == "registry.yarnpkg.com" || h == "registry.npmjs.com"
}

func isPublicPypiURL(raw string) bool {
	h := hostOf(raw)
	return h == "pypi.org" || h == "pypi.python.org" || h == "files.pythonhosted.org" || h == "upload.pypi.org"
}
