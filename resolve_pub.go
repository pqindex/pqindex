package main

import (
	"encoding/json"
	"net/url"
)

// pub, approximately: each package's version list from pub.dev with every version's pubspec; the highest version
// that is not retracted and meets the constraint (a bare version is exact, as in pub; ^ allows up to the next
// breaking version); its dependencies followed, those from an SDK (flutter), a path or git left out. pub solves one
// version per package across the tree; this keeps the first found per name. SDK constraints are not checked.

var pubBase = "https://pub.dev/api/packages/"

type pubVersion struct {
	Version   string `json:"version"`
	Retracted bool   `json:"retracted"`
	Pubspec   struct {
		Dependencies map[string]json.RawMessage `json:"dependencies"`
	} `json:"pubspec"`
}

// pubDepSpec reads a pubspec dependency value: "^1.2.0", null (any), or a map. A map with sdk, path or git is not
// from pub.dev; a hosted map gives its constraint as version.
func pubDepSpec(raw json.RawMessage) (string, bool) {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s, true
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return "", true // null: any version
	}
	for _, k := range []string{"sdk", "path", "git"} {
		if _, has := m[k]; has {
			return "", false
		}
	}
	if h, has := m["hosted"]; has {
		var host string
		var hm struct {
			URL string `json:"url"`
		}
		if json.Unmarshal(h, &host) == nil && host != "" || json.Unmarshal(h, &hm) == nil && hm.URL != "" {
			if host == "" {
				host = hm.URL
			}
			if u, err := url.Parse(host); err == nil && u.Host != "" && u.Host != "pub.dev" && u.Host != "pub.dartlang.org" {
				return "", false // another package server
			}
		}
	}
	var v string
	json.Unmarshal(m["version"], &v)
	return v, true
}

func pubPick(r regReq) regPicked {
	rng, ok := pubRange(r.spec)
	if !ok {
		return regPicked{}
	}
	b, err := fetchCached(pubBase+url.PathEscape(r.name), false)
	if err != nil {
		return registryMiss(r, err)
	}
	var doc struct {
		Versions []pubVersion `json:"versions"`
	}
	if json.Unmarshal(b, &doc) != nil {
		return regPicked{}
	}
	byVersion := map[string]*pubVersion{}
	var vs []string
	for i := range doc.Versions {
		pv := &doc.Versions[i]
		if pv.Retracted || pv.Version == "" {
			continue
		}
		byVersion[pv.Version] = pv
		vs = append(vs, pv.Version)
	}
	v := pickHighest(vs, rng, semverStable, nil)
	if v == "" {
		return regPicked{}
	}
	out := regPicked{version: v}
	for dn, raw := range byVersion[v].Pubspec.Dependencies {
		if spec, hosted := pubDepSpec(raw); hosted {
			out.deps = append(out.deps, regReq{name: dn, spec: spec})
		}
	}
	sortReqs(out.deps)
	return out
}

func (s *Scanner) resolvePub(directs []*Dep) bool {
	return s.resolveRegistry("pub", "pub.dev", directReqs(directs, nil), pubPick)
}
