package main

import (
	"sort"
	"strings"
	"sync"
)

// Trees for npm, Cargo, Composer and pub manifests without a lockfile, from the public registries (npmjs, the
// crates.io sparse index, Packagist, pub.dev). All four are approximate in the same way: per name, the first
// (nearest) requirement met wins, and the version picked is the highest that requirement allows; the package
// managers instead unify ranges across the tree (Cargo, Composer, pub) or nest duplicate versions (npm), and
// backtrack on conflicts. Optional dependencies, features and per-platform conditions are not evaluated.

// resolveMore resolves the ecosystems above; handled is false for any other.
func (s *Scanner) resolveMore(eco string, directs []*Dep) (handled, ok bool) {
	switch eco {
	case "npm":
		return true, s.resolveNpm(directs)
	case "cargo":
		return true, s.resolveCargo(directs)
	case "packagist":
		return true, s.resolvePackagist(directs)
	case "pub":
		return true, s.resolvePub(directs)
	case "swiftpm":
		return true, s.resolveSwiftPM(directs)
	case "cocoapods":
		return true, s.resolveCocoaPods(directs)
	}
	return false, false
}

// regReq is a requirement on a registry package: a name and the manifest's range for it.
type regReq struct {
	name, spec string
	dev        bool
	manifest   string // the direct's manifest; "" below it
}

// regPicked is what a registry says about a requirement.
type regPicked struct {
	name    string // the package installed: an npm alias resolves to its target ("" means the requested name)
	version string // "" when nothing satisfies the requirement or the package is not found
	deps    []regReq
	skip    bool // not a registry requirement (git, path, tarball …): neither resolved nor a failure
}

// resolveRegistry walks a tree level by level. pick looks one requirement up; label names the registry in Manifest.
func (s *Scanner) resolveRegistry(eco, label string, directs []regReq, pick func(regReq) regPicked) bool {
	ok := true
	resolved := map[string]bool{}
	level := directs
	for depth := 0; depth < resolveMaxDepth && len(level) > 0 && len(resolved) < resolveMaxPackages; depth++ {
		var todo []regReq
		for _, r := range level {
			if k := normName(eco, r.name); !resolved[k] {
				resolved[k] = true // claimed: the first requirement for a name wins
				todo = append(todo, r)
			}
		}
		results := make([]regPicked, len(todo))
		var wg sync.WaitGroup
		sem := make(chan struct{}, 8)
		for i, r := range todo {
			wg.Add(1)
			go func(i int, r regReq) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				results[i] = pick(r)
			}(i, r)
		}
		wg.Wait()
		var next []regReq
		for i, r := range todo {
			res := results[i]
			if res.skip {
				continue
			}
			if res.version == "" {
				if depth == 0 {
					ok = false
					resolveDebug(eco, "no version satisfies", r.name, r.spec, r.manifest)
				}
				continue
			}
			name := res.name
			if name == "" {
				name = r.name
			}
			if name != r.name {
				resolved[normName(eco, name)] = true
			}
			if depth == 0 {
				s.add(Dep{Ecosystem: eco, Name: name, Version: res.version, exact: true, Direct: true, Dev: r.dev, Manifest: r.manifest})
			} else {
				s.add(Dep{Ecosystem: eco, Name: name, Version: res.version, exact: true, Dev: r.dev, Manifest: "resolved from " + label})
			}
			for _, d := range res.deps {
				d.dev = r.dev
				next = append(next, d)
			}
		}
		level = next
	}
	return ok
}

// directReqs turns the scan's direct dependencies into requirements; exact rewrites a locked version (from a lockfile
// elsewhere in the repo) into the ecosystem's exact-version syntax.
func directReqs(directs []*Dep, exact func(string) string) []regReq {
	var out []regReq
	for _, d := range directs {
		spec := d.Version
		if d.exact && spec != "" && exact != nil {
			spec = exact(spec)
		}
		out = append(out, regReq{name: d.Name, spec: spec, dev: d.Dev, manifest: d.Manifest})
	}
	return out
}

// sortReqs orders requirements read from a JSON object, so that which one claims a name is the same every run.
func sortReqs(rs []regReq) {
	sort.SliceStable(rs, func(i, j int) bool { return rs[i].name < rs[j].name })
}

// registryMiss: a package the registry doesn't have (404: unpublished, a company's own, removed) can't be checked and
// stays UNCHECKED; the rest of the tree still resolves. Any other failure leaves the tree unresolved.
func registryMiss(r regReq, err error) regPicked {
	if strings.Contains(err.Error(), "404") {
		resolveDebug("registry", "not published (left unchecked)", r.name, r.spec, r.manifest)
		return regPicked{skip: true}
	}
	return regPicked{}
}
