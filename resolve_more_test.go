package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestRegistryRanges(t *testing.T) {
	parsers := map[string]func(string) (verRange, bool){"npm": npmRange, "cargo": cargoRange, "composer": composerRange, "pub": pubRange}
	cases := []struct {
		eco, spec, yes, no string
	}{
		{"npm", "^1.2.3", "1.9.0", "2.0.0"},
		{"npm", "^1.2.3", "1.2.3", "1.2.2"},
		{"npm", "^0.2.3", "0.2.9", "0.3.0"},
		{"npm", "^0.0.3", "0.0.3", "0.0.4"},
		{"npm", "~1.2", "1.2.9", "1.3.0"},
		{"npm", "~1.2.3", "1.2.4", "1.3.0"},
		{"npm", "1.x", "1.9.0", "2.0.0"},
		{"npm", "1", "1.0.1", "2.0.0"},
		{"npm", ">=1.0.0 <2", "1.5.0", "2.0.0"},
		{"npm", ">= 1.2.3 < 1.4", "1.3.0", "1.4.0"},
		{"npm", "1.2 - 2.3", "2.3.9", "2.4.0"},
		{"npm", "1.2.3 - 2.3.4", "2.3.4", "2.3.5"},
		{"npm", "^1 || ^3", "3.1.0", "2.0.0"},
		{"npm", "<=1.2", "1.2.9", "1.3.0"},
		{"npm", ">1.2", "1.3.0", "1.2.9"},
		{"npm", "1.2.3", "1.2.3", "1.2.4"},
		{"npm", "=v1.2.3", "1.2.3", "1.2.4"},
		{"npm", "*", "0.0.1", ""},
		{"npm", "^1.0.0-beta.2", "1.4.0", "2.0.0"},
		{"cargo", "1.2", "1.9.0", "2.0.0"},
		{"cargo", "0.8", "0.8.5", "0.9.0"},
		{"cargo", "0.0.3", "0.0.3", "0.0.4"},
		{"cargo", "=1.2.3", "1.2.3", "1.2.4"},
		{"cargo", ">=0.2, <0.4", "0.3.1", "0.4.0"},
		{"cargo", "~1.2.3", "1.2.9", "1.3.0"},
		{"cargo", "1.*", "1.5.0", "2.0.0"},
		{"cargo", "*", "9.0.0", ""},
		{"composer", "^1.2", "1.9.0", "2.0.0"},
		{"composer", "^0.3", "0.3.9", "0.4.0"},
		{"composer", "~1.2", "1.9.0", "2.0.0"},
		{"composer", "~1.2.3", "1.2.9", "1.3.0"},
		{"composer", "1.0.*", "1.0.7", "1.1.0"},
		{"composer", ">=1.0 <2.0", "1.9.9", "2.0.0"},
		{"composer", ">=1.0,<2.0", "1.0.0", "2.0.1"},
		{"composer", "^1 || ^3", "3.0.0", "2.5.0"},
		{"composer", "^1 | ^3", "1.0.0", "2.5.0"},
		{"composer", "1.2.3", "v1.2.3", "1.2.4"},
		{"composer", "1.2", "1.2.0", "1.2.1"},
		{"composer", ">=1.0 !=1.5.0", "1.6.0", "1.5.0"},
		{"composer", "^1.0@dev", "1.3.0", "2.0.0"},
		{"composer", "2.x-dev", "2.5.0", "3.0.0"},
		{"composer", "1.0 - 2.0", "2.0.9", "2.1.0"},
		{"pub", "^1.2.3", "1.9.0", "2.0.0"},
		{"pub", "^0.1.2", "0.1.9", "0.2.0"},
		{"pub", "^0.0.3", "0.0.9", "0.1.0"},
		{"pub", ">=1.0.0 <2.0.0", "1.5.0", "2.0.0"},
		{"pub", "1.2.3", "1.2.3", "1.2.4"},
		{"pub", "any", "7.0.0", ""},
	}
	for _, c := range cases {
		r, ok := parsers[c.eco](c.spec)
		if !ok {
			t.Errorf("%s %q did not parse", c.eco, c.spec)
			continue
		}
		if !r.allows(c.yes) {
			t.Errorf("%s %q should allow %s (%v)", c.eco, c.spec, c.yes, r)
		}
		if c.no != "" && r.allows(c.no) {
			t.Errorf("%s %q should not allow %s (%v)", c.eco, c.spec, c.no, r)
		}
	}
	for _, bad := range []string{"dev-main", "dev-master#abc123"} {
		if _, ok := composerRange(bad); ok {
			t.Errorf("composer %q should not parse", bad)
		}
	}
}

// registryServer serves fixed bodies by escaped path; it records the Accept header of each request.
func registryServer(t *testing.T, bodies map[string]string) (*httptest.Server, map[string]string) {
	accepts := map[string]string{}
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.EscapedPath()
		mu.Lock()
		accepts[p] = r.Header.Get("Accept")
		mu.Unlock()
		if b, ok := bodies[p]; ok {
			w.Write([]byte(b))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, accepts
}

func directsOf(eco string, specs ...string) []*Dep {
	var out []*Dep
	for i := 0; i+1 < len(specs); i += 2 {
		out = append(out, &Dep{Ecosystem: eco, Name: specs[i], Version: specs[i+1], Direct: true, Manifest: "m"})
	}
	return out
}

func checkTree(t *testing.T, s *Scanner, eco string, want map[string]string, absent ...string) {
	t.Helper()
	for name, v := range want {
		d := s.deps[eco+"\x00"+name]
		if d == nil || d.Version != v {
			t.Errorf("%s %s: want %s, got %+v", eco, name, v, d)
		}
	}
	for _, name := range absent {
		if d := s.deps[eco+"\x00"+name]; d != nil {
			t.Errorf("%s %s should not be in the tree: %+v", eco, name, d)
		}
	}
}

func newResolveScanner(t *testing.T) *Scanner {
	t.Setenv("PQINDEX_CACHE_DIR", t.TempDir())
	cat, _ := parseCatalog([]byte(`{"version":"t","packages":[]}`))
	return NewScanner(t.TempDir(), cat)
}

func TestResolveNpm(t *testing.T) {
	srv, accepts := registryServer(t, map[string]string{
		// "latest" (1.2.0) is preferred to the higher 1.5.0 when the range allows it, as npm does.
		"/app": `{"dist-tags":{"latest":"1.2.0"},"versions":{"1.0.0":{},"1.5.0":{},"2.0.0-beta.1":{},
			"1.2.0":{"dependencies":{"dep-b":"~2.1.0","@scope/c":"1.x","gh":"user/repo","fsevents":"^2"},"optionalDependencies":{"fsevents":"^2"},
			"devDependencies":{"devonly":"*"},"peerDependencies":{"peer":"*"}}}}`,
		// a deprecated release is passed over; a pre-release is not chosen.
		"/dep-b": `{"dist-tags":{"latest":"2.2.0"},"versions":{"2.1.0":{},"2.1.4":{"dependencies":{"leaf":">=1.0.0 <1.3.0 || ^3.0.0"}},
			"2.1.5":{"deprecated":"broken"},"2.1.6-rc.1":{},"2.2.0":{}}}`,
		"/leaf":       `{"dist-tags":{"latest":"3.1.0"},"versions":{"1.2.9":{},"1.3.0":{},"3.1.0":{}}}`,
		"/@scope%2fc": `{"dist-tags":{"latest":"1.4.0"},"versions":{"1.4.0":{}}}`,
		"/dep-d":      `{"dist-tags":{"latest":"2.0.0"},"versions":{"1.0.0":{},"2.0.0":{}}}`,
		"/tagged":     `{"dist-tags":{"latest":"2.0.0","next":"3.0.0-rc.1"},"versions":{"2.0.0":{},"3.0.0-rc.1":{}}}`,
		"/devonly":    `{"dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{}}}`,
		"/peer":       `{"dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{}}}`,
	})
	npmBase = srv.URL + "/"
	defer func() { npmBase = "https://registry.npmjs.org/" }()
	s := newResolveScanner(t)
	directs := directsOf("npm", "app", "^1.0.0", "old", "npm:dep-d@1", "tagged", "next", "local", "file:../x", "gh2", "github:a/b")
	directs[2].Dev = true
	if !s.resolveNpm(directs) {
		t.Fatal("tree should resolve")
	}
	checkTree(t, s, "npm", map[string]string{"app": "1.2.0", "dep-b": "2.1.4", "leaf": "3.1.0", "@scope/c": "1.4.0",
		"dep-d": "1.0.0", "tagged": "3.0.0-rc.1"}, "fsevents", "devonly", "peer", "gh", "local", "gh2")
	if d := s.deps["npm\x00dep-b"]; d == nil || d.Direct || d.Manifest != "resolved from npm" {
		t.Errorf("dep-b should be transitive, resolved from npm: %+v", d)
	}
	if d := s.deps["npm\x00tagged"]; d == nil || !d.Direct || !d.Dev {
		t.Errorf("tagged should be a direct dev dependency: %+v", d)
	}
	if !strings.Contains(accepts["/app"], "application/vnd.npm.install-v1+json") {
		t.Errorf("npm should ask for the abbreviated packument, sent Accept %q", accepts["/app"])
	}
	if s2 := newResolveScanner(t); !s2.resolveNpm(directsOf("npm", "app", "^1.0.0", "nope", "^1.0.0")) {
		t.Error("a direct dependency the registry doesn't have (404) stays unchecked; the tree still resolves")
	}
	if s2 := newResolveScanner(t); s2.resolveNpm(directsOf("npm", "app", "^9.0.0")) {
		t.Error("a range nothing satisfies should leave the tree unresolved")
	}
}

func TestResolveCargo(t *testing.T) {
	line := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	dep := func(name, req string, extra map[string]any) map[string]any {
		m := map[string]any{"name": name, "req": req, "optional": false, "kind": "normal"}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	srv, _ := registryServer(t, map[string]string{
		"/se/rd/serde": strings.Join([]string{
			line(map[string]any{"vers": "1.0.100", "yanked": false, "deps": []any{
				dep("serde_derive", "^1", map[string]any{"optional": true}),
				dep("syn", "^2.0", map[string]any{"kind": nil}),
				dep("cc", "^1", map[string]any{"kind": "build"}),
				dep("rand", "^0.9", map[string]any{"kind": "dev"}),
				dep("myrand", "0.8", map[string]any{"package": "rand"}),
				dep("elsewhere", "1", map[string]any{"registry": "https://my.registry/index"}),
			}}),
			line(map[string]any{"vers": "1.0.200", "yanked": true, "deps": []any{}}),
			line(map[string]any{"vers": "1.1.0-alpha.1", "yanked": false, "deps": []any{}}),
			line(map[string]any{"vers": "2.0.0", "yanked": false, "deps": []any{}}),
		}, "\n") + "\n",
		"/3/s/syn":    line(map[string]any{"vers": "2.0.1", "deps": []any{dep("a", "=0.1.0", nil)}}) + "\n" + line(map[string]any{"vers": "2.0.2", "yanked": true}),
		"/1/a":        line(map[string]any{"vers": "0.1.0"}) + "\n" + line(map[string]any{"vers": "0.1.1"}),
		"/ra/nd/rand": line(map[string]any{"vers": "0.8.5"}) + "\n" + line(map[string]any{"vers": "0.9.0"}),
		"/2/cc":       line(map[string]any{"vers": "1.0.0"}),
	})
	cratesBase = srv.URL + "/"
	defer func() { cratesBase = "https://index.crates.io/" }()
	s := newResolveScanner(t)
	if !s.resolveCargo(directsOf("cargo", "serde", "1.0")) {
		t.Fatal("tree should resolve")
	}
	checkTree(t, s, "cargo", map[string]string{"serde": "1.0.100", "syn": "2.0.1", "a": "0.1.0", "rand": "0.8.5"},
		"serde_derive", "cc", "myrand", "elsewhere")
	locked := directsOf("cargo", "a", "0.1.0")
	locked[0].exact = true // a version from a Cargo.lock elsewhere in the repo is exact, not ^0.1.0
	if s2 := newResolveScanner(t); !s2.resolveCargo(locked) || s2.deps["cargo\x00a"].Version != "0.1.0" {
		t.Error("a locked direct version should be kept")
	}
	if s2 := newResolveScanner(t); !s2.resolveCargo(directsOf("cargo", "nope", "1")) {
		t.Error("a crate missing from the index (404) stays unchecked; the tree still resolves")
	}
}

func TestResolvePackagist(t *testing.T) {
	srv, _ := registryServer(t, map[string]string{
		// minified: later entries inherit from earlier ones; "__unset" removes a field.
		"/p2/monolog/monolog.json": `{"minified":"composer/2.0","packages":{"monolog/monolog":[
			{"name":"monolog/monolog","version":"3.6.0","version_normalized":"3.6.0.0","require":{"php":">=8.1","psr/log":"^2.0 || ^3.0"}},
			{"version":"2.10.0-RC1","version_normalized":"2.10.0.0-RC1"},
			{"version":"2.9.3","version_normalized":"2.9.3.0","require":{"php":">=7.2","ext-json":"*","psr/log":"^1.0.1 || ^2.0 || ^3.0"}},
			{"version":"2.9.2","version_normalized":"2.9.2.0","require":"__unset"}]}}`,
		"/p2/psr/log.json": `{"minified":"composer/2.0","packages":{"psr/log":[
			{"name":"psr/log","version":"3.0.2","require":{"php":">=8.0.0","psr/container":"~1.1"}},
			{"version":"2.0.0"},{"version":"1.1.4","require":{"php":">=5.3.0"}}]}}`,
		"/p2/psr/container.json": `{"minified":"composer/2.0","packages":{"psr/container":[
			{"name":"psr/container","version":"2.0.0","require":[]},{"version":"v1.3.0-beta1"},{"version":"v1.2.0"},{"version":"1.1.2"}]}}`,
		"/p2/acme/onlybeta.json": `{"packages":{"acme/onlybeta":[{"name":"acme/onlybeta","version":"0.1.0-beta2","require":{}}]}}`,
	})
	packagistBase = srv.URL + "/p2/"
	defer func() { packagistBase = "https://repo.packagist.org/p2/" }()
	s := newResolveScanner(t)
	if !s.resolvePackagist(directsOf("packagist", "monolog/monolog", "^2.9", "php", ">=8.1", "ext-mbstring", "*", "acme/onlybeta", "^0.1@beta")) {
		t.Fatal("tree should resolve")
	}
	checkTree(t, s, "packagist", map[string]string{"monolog/monolog": "2.9.3", "psr/log": "3.0.2", "psr/container": "v1.2.0",
		"acme/onlybeta": "0.1.0-beta2"}, "php", "ext-json", "ext-mbstring")
	var doc struct {
		Packages map[string][]map[string]json.RawMessage `json:"packages"`
	}
	json.Unmarshal([]byte(`{"packages":{"x/y":[{"version":"2","require":{"a/b":"1"},"license":["MIT"]},{"version":"1","require":"__unset"}]}}`), &doc)
	vs := packagistVersions(doc.Packages["x/y"])
	if _, has := vs[1]["require"]; has || string(vs[1]["license"]) != `["MIT"]` || string(vs[1]["version"]) != `"1"` {
		t.Errorf("minified expansion: %v", vs[1])
	}
	if s2 := newResolveScanner(t); !s2.resolvePackagist(directsOf("packagist", "acme/nope", "^1")) {
		t.Error("a package missing from Packagist (404) stays unchecked; the tree still resolves")
	}
	if s2 := newResolveScanner(t); s2.resolvePackagist(directsOf("packagist", "psr/log", "dev-main")) {
		t.Error("a dev-branch constraint should leave the tree unresolved")
	}
}

func TestResolvePub(t *testing.T) {
	srv, _ := registryServer(t, map[string]string{
		"/api/packages/http": `{"name":"http","versions":[
			{"version":"1.1.0","pubspec":{"dependencies":{}}},
			{"version":"1.2.1","pubspec":{"dependencies":{"async":"^2.5.0","meta":null,"flutter":{"sdk":"flutter"},
				"local":{"path":"../x"},"gitdep":{"git":"https://example.com/g.git"},
				"web":{"hosted":"https://pub.dev","version":"^0.5.0"},
				"private":{"hosted":{"name":"private","url":"https://pub.example.com"},"version":"^1.0.0"}}}},
			{"version":"1.3.0","retracted":true,"pubspec":{}},
			{"version":"2.0.0-dev.1","pubspec":{}}]}`,
		"/api/packages/async":      `{"versions":[{"version":"2.5.0"},{"version":"2.11.0","pubspec":{"dependencies":{"collection":">=1.15.0 <2.0.0"}}},{"version":"3.0.0"}]}`,
		"/api/packages/collection": `{"versions":[{"version":"1.18.0"},{"version":"1.19.0-dev"},{"version":"2.0.0"}]}`,
		"/api/packages/meta":       `{"versions":[{"version":"1.11.0"},{"version":"1.12.0"}]}`,
		"/api/packages/web":        `{"versions":[{"version":"0.5.0"},{"version":"0.5.1"},{"version":"1.0.0"}]}`,
		"/api/packages/path":       `{"versions":[{"version":"1.8.0"},{"version":"1.9.0"}]}`,
	})
	pubBase = srv.URL + "/api/packages/"
	defer func() { pubBase = "https://pub.dev/api/packages/" }()
	s := newResolveScanner(t)
	if !s.resolvePub(directsOf("pub", "http", "^1.1.0", "path", "1.8.0")) {
		t.Fatal("tree should resolve")
	}
	checkTree(t, s, "pub", map[string]string{"http": "1.2.1", "async": "2.11.0", "collection": "1.18.0", "meta": "1.12.0",
		"web": "0.5.1", "path": "1.8.0"}, "flutter", "local", "gitdep", "private")
	if s2 := newResolveScanner(t); !s2.resolvePub(directsOf("pub", "nope", "^1.0.0")) {
		t.Error("a package missing from pub.dev (404) stays unchecked; the tree still resolves")
	}
}

func TestResolveMoreDispatch(t *testing.T) {
	s := newResolveScanner(t)
	if handled, _ := s.resolveMore("hex", nil); handled {
		t.Error("hex is not handled")
	}
	for _, eco := range []string{"npm", "cargo", "packagist", "pub"} {
		if handled, ok := s.resolveMore(eco, nil); !handled || !ok {
			t.Errorf("%s: handled %v ok %v", eco, handled, ok)
		}
	}
}

func TestRegistryErrorsStillLeaveTheTreeUnresolved(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
	defer srv.Close()
	t.Setenv("PQINDEX_CACHE_DIR", t.TempDir())
	saved := npmBase
	npmBase = srv.URL + "/"
	defer func() { npmBase = saved }()
	if s := newResolveScanner(t); s.resolveNpm(directsOf("npm", "app", "^1.0.0")) {
		t.Error("a registry that fails (not a 404) must leave the tree unresolved")
	}
}
