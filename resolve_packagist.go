package main

import (
	"encoding/json"
	"regexp"
	"strings"
)

// Composer, approximately: each package's metadata from Packagist (the p2 API, tagged releases only); the highest
// stable release the constraint allows, or the highest pre-release when no stable one does (Composer itself would
// stop at its minimum-stability); `require` followed, platform requirements (php, ext-*, lib-*) left out. Composer
// picks one version per package across the whole tree; this keeps the first found per name. A dev-branch
// constraint ("dev-main") is not resolved.

var packagistBase = "https://repo.packagist.org/p2/"

var composerStable = regexp.MustCompile(`^[vV]?\d+(\.\d+)*$`)

// packagistVersions expands Packagist's minified p2 list: each entry repeats only the fields that differ from the
// one before it, and "__unset" removes a field.
func packagistVersions(raw []map[string]json.RawMessage) []map[string]json.RawMessage {
	out := make([]map[string]json.RawMessage, 0, len(raw))
	prev := map[string]json.RawMessage{}
	for _, e := range raw {
		cur := make(map[string]json.RawMessage, len(prev)+len(e))
		for k, v := range prev {
			cur[k] = v
		}
		for k, v := range e {
			if string(v) == `"__unset"` {
				delete(cur, k)
			} else {
				cur[k] = v
			}
		}
		out = append(out, cur)
		prev = cur
	}
	return out
}

func packagistPick(r regReq) regPicked {
	if isPlatformPackage(r.name) || !strings.Contains(r.name, "/") {
		return regPicked{skip: true}
	}
	rng, ok := composerRange(r.spec)
	if !ok {
		return regPicked{}
	}
	name := strings.ToLower(r.name)
	b, err := fetchCached(packagistBase+name+".json", false)
	if err != nil {
		return registryMiss(r, err)
	}
	var doc struct {
		Packages map[string][]map[string]json.RawMessage `json:"packages"`
	}
	if json.Unmarshal(b, &doc) != nil {
		return regPicked{}
	}
	entries := packagistVersions(doc.Packages[name])
	byVersion := map[string]map[string]json.RawMessage{}
	var vs []string
	for _, e := range entries {
		var v string
		if json.Unmarshal(e["version"], &v) != nil || v == "" || strings.HasPrefix(v, "dev-") {
			continue
		}
		if _, dup := byVersion[v]; !dup {
			byVersion[v] = e
			vs = append(vs, v)
		}
	}
	stable := func(v string) bool { return composerStable.MatchString(v) }
	v := ""
	if spec := strings.TrimSpace(r.spec); byVersion[spec] != nil {
		v = spec
	} else {
		v = pickHighest(vs, rng, stable, nil)
	}
	if v == "" {
		return regPicked{}
	}
	out := regPicked{version: v}
	var require map[string]string
	if raw := byVersion[v]["require"]; len(raw) > 0 && json.Unmarshal(raw, &require) != nil {
		require = nil // "require": [] when empty
	}
	for dn, ds := range require {
		if isPlatformPackage(dn) {
			continue
		}
		if strings.TrimSpace(ds) == "self.version" {
			ds = v
		}
		out.deps = append(out.deps, regReq{name: dn, spec: ds})
	}
	sortReqs(out.deps)
	return out
}

func (s *Scanner) resolvePackagist(directs []*Dep) bool {
	return s.resolveRegistry("packagist", "Packagist", directReqs(directs, nil), packagistPick)
}
