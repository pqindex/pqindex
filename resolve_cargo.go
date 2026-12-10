package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"strings"
)

// Cargo, approximately: each crate's file in the crates.io sparse index (one JSON line per published version);
// the highest version that is not yanked and meets the requirement (a bare version means ^, as in Cargo); its
// normal dependencies that are not optional, for every target platform (as Cargo.lock lists them), with `package`
// renames followed. Features are not evaluated, so optional dependencies a feature turns on are left out; Cargo
// unifies one version per semver-compatible range across the tree, this keeps the first found per name.

var cratesBase = "https://index.crates.io/"

type crateVersion struct {
	Vers   string `json:"vers"`
	Yanked bool   `json:"yanked"`
	Deps   []struct {
		Name     string `json:"name"`
		Req      string `json:"req"`
		Optional bool   `json:"optional"`
		Kind     string `json:"kind"`
		Package  string `json:"package"`
		Registry string `json:"registry"`
	} `json:"deps"`
}

// crateIndexPath is a crate's path in the index: 1/a, 2/ab, 3/a/abc, ab/cd/abcd….
func crateIndexPath(name string) string {
	n := strings.ToLower(name)
	switch len(n) {
	case 0:
		return ""
	case 1:
		return "1/" + n
	case 2:
		return "2/" + n
	case 3:
		return "3/" + n[:1] + "/" + n
	}
	return n[:2] + "/" + n[2:4] + "/" + n
}

func cargoPick(r regReq) regPicked {
	rng, ok := cargoRange(r.spec)
	if !ok {
		return regPicked{}
	}
	b, err := fetchCached(cratesBase+crateIndexPath(r.name), false)
	if err != nil {
		return registryMiss(r, err)
	}
	byVersion := map[string]*crateVersion{}
	var vs []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		var cv crateVersion
		if json.Unmarshal(sc.Bytes(), &cv) != nil || cv.Yanked || cv.Vers == "" {
			continue
		}
		byVersion[cv.Vers] = &cv
		vs = append(vs, cv.Vers)
	}
	v := pickHighest(vs, rng, semverStable, nil)
	if v == "" {
		return regPicked{}
	}
	out := regPicked{version: v}
	for _, d := range byVersion[v].Deps {
		if d.Optional || d.Kind != "" && d.Kind != "normal" || d.Registry != "" {
			continue
		}
		name := d.Name
		if d.Package != "" {
			name = d.Package
		}
		out.deps = append(out.deps, regReq{name: name, spec: d.Req})
	}
	return out
}

func (s *Scanner) resolveCargo(directs []*Dep) bool {
	return s.resolveRegistry("cargo", "crates.io", directReqs(directs, func(v string) string { return "=" + v }), cargoPick)
}
