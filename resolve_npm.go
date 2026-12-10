package main

import (
	"encoding/json"
	"strings"
)

// npm, approximately: each package's abbreviated packument from the npm registry; npm's own pick for a range (the
// "latest" dist-tag when the range allows it, else the highest release it allows, avoiding deprecated versions);
// dependencies and optionalDependencies followed, peerDependencies and devDependencies not. npm nests a second copy
// of a package when ranges conflict; this keeps the first version found per name.

var npmBase = "https://registry.npmjs.org/"

const npmAbbreviated = "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*"

type npmPackument struct {
	DistTags map[string]string `json:"dist-tags"`
	Versions map[string]struct {
		Dependencies         map[string]string `json:"dependencies"`
		OptionalDependencies map[string]string `json:"optionalDependencies"`
		Deprecated           json.RawMessage   `json:"deprecated"`
	} `json:"versions"`
}

func npmURL(name string) string {
	return npmBase + strings.Replace(name, "/", "%2f", 1)
}

// npmRegistrySpec splits an npm alias ("npm:pkg@^1") into its target, and reports specs that never come from the
// registry (git, GitHub shorthand, file, link, workspace, tarball URLs, yarn's portal: and patch:).
func npmRegistrySpec(name, spec string) (string, string, bool) {
	spec = strings.TrimSpace(spec)
	if rest, ok := strings.CutPrefix(spec, "npm:"); ok {
		i := strings.LastIndex(rest, "@")
		if i <= 0 {
			return rest, "", true
		}
		return rest[:i], rest[i+1:], true
	}
	for _, p := range []string{"git+", "git:", "github:", "gitlab:", "bitbucket:", "file:", "link:", "workspace:",
		"http:", "https:", "portal:", "patch:", "exec:"} {
		if strings.HasPrefix(spec, p) {
			return "", "", false
		}
	}
	if strings.Contains(spec, "/") || strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "~/") {
		return "", "", false // "user/repo" (GitHub) or a local path
	}
	return name, spec, true
}

func npmPick(r regReq) regPicked {
	name, spec, ok := npmRegistrySpec(r.name, r.spec)
	if !ok {
		return regPicked{skip: true}
	}
	b, err := fetchCached(npmURL(name), false, "Accept", npmAbbreviated)
	if err != nil {
		return registryMiss(r, err)
	}
	var p npmPackument
	if json.Unmarshal(b, &p) != nil {
		return regPicked{}
	}
	v := ""
	if _, exact := p.Versions[strings.TrimPrefix(strings.TrimPrefix(spec, "="), "v")]; exact {
		v = strings.TrimPrefix(strings.TrimPrefix(spec, "="), "v")
	} else if tag, isTag := p.DistTags[spec]; isTag && spec != "" {
		v = tag
	} else if rng, ok := npmRange(spec); ok {
		if latest := p.DistTags["latest"]; latest != "" && rng.allows(latest) && semverStable(latest) {
			if _, has := p.Versions[latest]; has {
				v = latest
			}
		}
		if v == "" {
			vs := make([]string, 0, len(p.Versions))
			for k := range p.Versions {
				vs = append(vs, k)
			}
			v = pickHighest(vs, rng, semverStable, func(k string) bool {
				d := p.Versions[k].Deprecated
				return len(d) == 0 || string(d) == "false" || string(d) == `""`
			})
		}
	}
	if v == "" {
		return regPicked{}
	}
	meta := p.Versions[v]
	out := regPicked{name: name, version: v}
	for _, m := range []map[string]string{meta.Dependencies, meta.OptionalDependencies} {
		for dn, ds := range m {
			out.deps = append(out.deps, regReq{name: dn, spec: ds})
		}
	}
	sortReqs(out.deps)
	return out
}

func (s *Scanner) resolveNpm(directs []*Dep) bool {
	return s.resolveRegistry("npm", "npm", directReqs(directs, nil), npmPick)
}
