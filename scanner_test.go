package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
)

const testCatalog = `{
  "version": "test",
  "packages": [
    {"ecosystem": "npm", "name": "jsonwebtoken", "status": "vulnerable", "algorithms": ["RSA", "ECDSA"], "pq_since": null},
    {"ecosystem": "npm", "name": "node-forge", "status": "vulnerable", "algorithms": ["RSA"], "pq_since": null},
    {"ecosystem": "pypi", "name": "pyjwt", "status": "vulnerable", "algorithms": ["RSA"], "pq_since": null},
    {"ecosystem": "pypi", "name": "paramiko", "status": "vulnerable", "algorithms": ["RSA"], "pq_since": null},
    {"ecosystem": "go", "name": "go-stdlib", "status": "partial", "algorithms": ["ECDH"], "pq_since": "1.24"},
    {"ecosystem": "go", "name": "github.com/golang-jwt/jwt", "status": "vulnerable", "algorithms": ["RSA"], "pq_since": null},
    {"ecosystem": "go", "name": "github.com/cloudflare/circl", "status": "pq-ready", "algorithms": [], "pq_since": null},
    {"ecosystem": "cargo", "name": "rustls", "status": "partial", "algorithms": ["ECDH"], "pq_since": "0.23.27"}
  ]
}`

func demoReport(t *testing.T) *Report {
	t.Helper()
	cat, err := parseCatalog([]byte(testCatalog))
	if err != nil {
		t.Fatal(err)
	}
	root, _ := filepath.Abs("testdata/demo-repo")
	return NewScanner(root, cat).Run()
}

func find(r *Report, eco, name string) *ReportPackage {
	for i := range r.Packages {
		if r.Packages[i].Ecosystem == eco && r.Packages[i].Name == name {
			return &r.Packages[i]
		}
	}
	return nil
}

func TestNpmPrivateDetection(t *testing.T) {
	r := demoReport(t)
	ak := find(r, "npm", "@acme/auth-kit")
	if ak == nil || ak.Visibility != "private" || !strings.Contains(ak.PrivateReason, "npm.acme.internal") {
		t.Fatalf("@acme/auth-kit should be private via npm.acme.internal, got %+v", ak)
	}
	if ak.Status != "vulnerable" || ak.Source != "local-scan" || len(ak.Evidence) == 0 {
		t.Fatalf("@acme/auth-kit should be vulnerable from its own source, got %+v", ak)
	}
	if len(ak.Via) != 1 || ak.Via[0] != "jsonwebtoken" {
		t.Fatalf("@acme/auth-kit via = %v, want [jsonwebtoken]", ak.Via)
	}
	if jw := find(r, "npm", "jsonwebtoken"); jw == nil || jw.Visibility != "public" || jw.Version != "9.0.2" || !jw.Direct {
		t.Fatalf("jsonwebtoken should be public, direct, lockfile version 9.0.2: %+v", jw)
	}
	if ms := find(r, "npm", "ms"); ms == nil || ms.Direct {
		t.Fatalf("ms should be a transitive dependency: %+v", ms)
	}
}

func TestNpmScopeRegistryWithoutLockfile(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"x","dependencies":{"@corp/a":"1.0.0","left-pad":"1.3.0"}}`), 0o644)
	os.WriteFile(filepath.Join(dir, ".npmrc"), []byte("@corp:registry=https://npm.corp.example/\n"), 0o644)
	cat, _ := parseCatalog([]byte(testCatalog))
	r := NewScanner(dir, cat).Run()
	if p := find(r, "npm", "@corp/a"); p == nil || p.Visibility != "private" {
		t.Fatalf("@corp/a should be private by scope registry: %+v", p)
	}
	if p := find(r, "npm", "left-pad"); p == nil || p.Visibility != "public" {
		t.Fatalf("left-pad should be public: %+v", p)
	}
}

func TestGoStdlibVersionRule(t *testing.T) {
	r := demoReport(t)
	std := find(r, "go", "go-stdlib")
	if std == nil || std.Version != "1.22" || std.Status != "vulnerable" {
		t.Fatalf("go 1.22 should make go-stdlib vulnerable: %+v", std)
	}
	cat, _ := parseCatalog([]byte(testCatalog))
	e := cat.Lookup("go", "go-stdlib")
	for v, want := range map[string]string{"1.23.4": "vulnerable", "1.24": "partial", "1.24.0": "partial", "1.25.1": "partial"} {
		if got, _ := catalogStatus(e, v); got != want {
			t.Errorf("go-stdlib %s: got %s want %s", v, got, want)
		}
	}
}

func TestGoPrivacyAndMajorVersionLookup(t *testing.T) {
	r := demoReport(t)
	if k := find(r, "go", "git.acme.internal/platform/keys"); k == nil || k.Visibility != "private" || k.Status != "vulnerable" {
		t.Fatalf("vendored private module should be private and vulnerable: %+v", k)
	}
	if j := find(r, "go", "github.com/golang-jwt/jwt/v5"); j == nil || j.Source != "catalog" || j.Status != "vulnerable" {
		t.Fatalf("/v5 module should match the catalogue entry without the suffix: %+v", j)
	}
	t.Setenv("GOPRIVATE", "github.com/acme")
	if priv, _ := goModulePrivacy("github.com/acme/billing/v2"); !priv {
		t.Error("GOPRIVATE glob should match a deeper module path")
	}
	if priv, _ := goModulePrivacy("github.com/other/x"); priv {
		t.Error("github.com/other/x should be public")
	}
}

func TestPQSinceComparison(t *testing.T) {
	cases := []struct {
		v, since string
		below    bool
	}{
		{"0.23.26", "0.23.27", true}, {"0.23.27", "0.23.27", false}, {"0.24.0", "0.23.27", false},
		{"^9.0.2", "10", true}, {"3.5.0", "3.5.0", false}, {"3.4.1", "3.5.0", true}, {"v1.2", "1.10", true},
		{"", "1.0", false}, {"latest", "1.0", false},
	}
	for _, c := range cases {
		if got := belowVersion(c.v, c.since); got != c.below {
			t.Errorf("belowVersion(%q, %q) = %v, want %v", c.v, c.since, got, c.below)
		}
	}
	cat, _ := parseCatalog([]byte(testCatalog))
	if st, why := catalogStatus(cat.Lookup("cargo", "rustls"), "0.23.20"); st != "vulnerable" || why != "below 0.23.27" {
		t.Errorf("rustls 0.23.20: got %s (%s)", st, why)
	}
}

func TestSourcePatterns(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"a.go":   "import \"crypto/ecdh\"\nimport \"crypto/mlkem\"\n",
		"b.ts":   "const k = generateKeyPairSync('ed25519');\n",
		"c.py":   "from cryptography.hazmat.primitives.asymmetric import dh, x25519\n",
		"D.java": "KeyPairGenerator.getInstance(\"RSA\");\nCipher.getInstance(\"AES/GCM/NoPadding\");\nSignature.getInstance(\"SHA256withECDSA\");\n",
		"e.rb":   "OpenSSL::PKey::EC.generate('prime256v1')\n",
		"f.php":  "$k = openssl_pkey_new();\n",
		"g.cs":   "using var rsa = RSA.Create();\n",
		"h.rs":   "use x25519_dalek::EphemeralSecret;\n",
	}
	for n, c := range files {
		os.WriteFile(filepath.Join(dir, n), []byte(c), 0o644)
	}
	res := scanSource(dir, dir)
	for _, a := range []string{"ECDH", "EdDSA", "DH", "X25519", "RSA", "ECDSA"} {
		if !res.Classical[a] {
			t.Errorf("expected %s to be detected; got %v", a, res.Algorithms())
		}
	}
	if !res.PQ || res.Status() != "pq-optional" {
		t.Errorf("crypto/mlkem plus classical should be pq-optional, got %s", res.Status())
	}
	if len(res.Evidence) > maxEvidence+maxPQEvidence {
		t.Errorf("evidence not capped: %d", len(res.Evidence))
	}
	pqShown := false
	for _, e := range res.Evidence {
		pqShown = pqShown || e.Algorithm == "ML-KEM"
	}
	if !pqShown {
		t.Errorf("the post-quantum hit behind pq-optional must appear in the evidence, got %+v", res.Evidence)
	}

	pqOnly := t.TempDir()
	os.WriteFile(filepath.Join(pqOnly, "k.ts"), []byte("import { ml_kem768 } from '@noble/post-quantum/ml-kem';\n"), 0o644)
	if st := scanSource(pqOnly, pqOnly).Status(); st != "pq-ready" {
		t.Errorf("PQ-only source should be pq-ready, got %s", st)
	}
	clean := t.TempDir()
	os.WriteFile(filepath.Join(clean, "x.js"), []byte("createHash('sha256')\n"), 0o644)
	if st := scanSource(clean, clean).Status(); st != "clean" {
		t.Errorf("hash-only source should be clean, got %s", st)
	}
}

func TestUploadFileHasNoPrivateNames(t *testing.T) {
	r := demoReport(t)
	b, err := json.Marshal(r.Upload())
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, p := range r.Packages {
		if p.Visibility == "private" && strings.Contains(s, `"`+p.Name+`"`) {
			t.Errorf("upload file leaks private package %s", p.Name)
		}
	}
	for _, leak := range []string{"acme", "node_modules", "evidence", "checkout-service"} {
		if strings.Contains(s, leak) {
			t.Errorf("upload file contains %q: %s", leak, s)
		}
	}
	var u UploadFile
	json.Unmarshal(b, &u)
	if u.Kind != "public-dependencies" || len(u.Packages) == 0 {
		t.Errorf("bad upload file: %+v", u)
	}
}

func TestCLIWritesBothFiles(t *testing.T) {
	out := t.TempDir()
	catFile := filepath.Join(out, "cat.json")
	os.WriteFile(catFile, []byte(testCatalog), 0o644)
	var stdout, stderr bytes.Buffer
	code := run([]string{"scan", "testdata/demo-repo", "--out", out, "--catalog", catFile}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	for _, f := range []string{"pq-report.json", "pq-public.json"} {
		if !exists(filepath.Join(out, f)) {
			t.Errorf("%s not written", f)
		}
	}
	if !strings.Contains(stdout.String(), "public packages only") {
		t.Errorf("summary missing the upload note:\n%s", stdout.String())
	}
}

func TestRequirementParsing(t *testing.T) {
	cases := []struct {
		line, name, ver string
		private         bool
	}{
		{"pyjwt==2.8.0", "pyjwt", "2.8.0", false},
		{"requests>=2.31 ; python_version > '3.8'", "requests", ">=2.31", false},
		{"acme-tokens @ git+https://git.acme.internal/acme-tokens.git", "acme-tokens", "", true},
		{"-e git+https://git.corp/x.git#egg=corp-x", "corp-x", "", true},
		{"uvicorn[standard]==0.30.1", "uvicorn", "0.30.1", false},
	}
	for _, c := range cases {
		n, v, p, _, _, ok := parseRequirement(c.line)
		if !ok || n != c.name || v != c.ver || p != c.private {
			t.Errorf("%q → %q %q %v %v", c.line, n, v, p, ok)
		}
	}
	if normName("pypi", "Foo_Bar.baz") != "foo-bar-baz" {
		t.Error("PEP 503 normalisation")
	}
}

func TestOtherEcosystems(t *testing.T) {
	dir := t.TempDir()
	w := func(name, body string) {
		p := filepath.Join(dir, filepath.FromSlash(name))
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(body), 0o644)
	}
	w("Cargo.toml", "[package]\nname = \"svc\"\nversion = \"0.1.0\"\n\n[dependencies]\nrustls = \"0.23\"\ncorp-crypto = { path = \"crates/corp-crypto\" }\n\n[dependencies.ring]\nversion = \"0.17\"\n")
	w("Cargo.lock", "[[package]]\nname = \"rustls\"\nversion = \"0.23.20\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"svc\"\nversion = \"0.1.0\"\n")
	w("crates/corp-crypto/Cargo.toml", "[package]\nname = \"corp-crypto\"\nversion = \"0.2.0\"\n")
	w("crates/corp-crypto/src/lib.rs", "use rsa::RsaPrivateKey;\n")
	w("java/pom.xml", `<project><groupId>com.acme.pay</groupId><artifactId>pay-api</artifactId><version>1.0</version>
<properties><jjwt.version>0.12.6</jjwt.version></properties>
<dependencies>
<dependency><groupId>io.jsonwebtoken</groupId><artifactId>jjwt-api</artifactId><version>${jjwt.version}</version></dependency>
<dependency><groupId>com.acme.pay</groupId><artifactId>pay-keys</artifactId><version>2.0</version></dependency>
</dependencies></project>`)
	w("ruby/Gemfile.lock", "GIT\n  remote: https://git.corp.example/corp-auth.git\n  revision: abc\n  specs:\n    corp-auth (1.0.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    jwt (2.8.1)\n      base64\n\nDEPENDENCIES\n  corp-auth!\n  jwt (~> 2.8)\n")
	w("php/composer.json", `{"name":"corp/site","require":{"php":">=8.1","firebase/php-jwt":"^6.10","corp/sso":"^1.0"},"repositories":[{"type":"vcs","url":"https://git.corp.example/sso.git"}]}`)
	w("php/composer.lock", `{"packages":[{"name":"firebase/php-jwt","version":"v6.10.1","source":{"type":"git","url":"https://github.com/firebase/php-jwt.git"}},{"name":"corp/sso","version":"1.0.3","source":{"type":"git","url":"https://git.corp.example/sso.git"}}]}`)
	w("dotnet/Api.csproj", `<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="System.IdentityModel.Tokens.Jwt" Version="8.0.1" /></ItemGroup></Project>`)
	w("py/pyproject.toml", "[tool.poetry]\nname = \"worker\"\nversion = \"0.1.0\"\n\n[tool.poetry.dependencies]\npython = \"^3.11\"\npyjwt = \"^2.8\"\ncorp-tokens = { version = \"^1.0\", source = \"corp\" }\n\n[[tool.poetry.source]]\nname = \"corp\"\nurl = \"https://pypi.corp.example/simple\"\n")

	cat, _ := parseCatalog([]byte(testCatalog))
	r := NewScanner(dir, cat).Run()
	want := []struct{ eco, name, vis, status string }{
		{"cargo", "rustls", "public", "vulnerable"}, // 0.23.20 is below pq_since 0.23.27
		{"cargo", "ring", "public", "unknown"},
		{"cargo", "corp-crypto", "private", "vulnerable"},
		{"maven", "io.jsonwebtoken:jjwt-api", "public", "unknown"},
		{"maven", "com.acme.pay:pay-keys", "private", "unknown"},
		{"rubygems", "corp-auth", "private", "unknown"},
		{"rubygems", "jwt", "public", "unknown"},
		{"packagist", "corp/sso", "private", "unknown"},
		{"packagist", "firebase/php-jwt", "public", "unknown"},
		{"nuget", "system.identitymodel.tokens.jwt", "public", "unknown"},
		{"pypi", "corp-tokens", "private", "unknown"},
		{"pypi", "pyjwt", "public", "vulnerable"},
	}
	for _, c := range want {
		p := find(r, c.eco, c.name)
		if p == nil {
			t.Errorf("%s %s missing", c.eco, c.name)
			continue
		}
		if p.Visibility != c.vis || p.Status != c.status {
			t.Errorf("%s %s: got %s/%s want %s/%s (%s)", c.eco, c.name, p.Visibility, p.Status, c.vis, c.status, p.PrivateReason)
		}
	}
	if p := find(r, "maven", "io.jsonwebtoken:jjwt-api"); p != nil && p.Version != "0.12.6" {
		t.Errorf("maven property not resolved: %q", p.Version)
	}
	n := 0
	for _, p := range r.Packages {
		if p.Ecosystem == "cargo" && p.Name == "svc" {
			n++
			if p.PrivateReason != "this repository" {
				t.Errorf("svc should be the repository itself, got %q", p.PrivateReason)
			}
		}
	}
	if n != 1 {
		t.Errorf("the repo's own crate should appear once (as itself), got %d", n)
	}
}

func TestNpmCorporateMirrorStaysPublic(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"x","dependencies":{"jsonwebtoken":"9.0.2","@corp/a":"1.0.0"}}`), 0o644)
	os.WriteFile(filepath.Join(dir, ".npmrc"), []byte("registry=https://artifactory.corp.example/api/npm/npm/\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{
	  "":{"name":"x","dependencies":{"jsonwebtoken":"9.0.2","@corp/a":"1.0.0"}},
	  "node_modules/jsonwebtoken":{"version":"9.0.2","resolved":"https://artifactory.corp.example/api/npm/npm/jsonwebtoken/-/jsonwebtoken-9.0.2.tgz"},
	  "node_modules/@corp/a":{"version":"1.0.0","resolved":"https://artifactory.corp.example/api/npm/npm/@corp/a/-/a-1.0.0.tgz"}}}`), 0o644)
	cat, _ := parseCatalog([]byte(testCatalog))
	r := NewScanner(dir, cat).Run()
	if p := find(r, "npm", "jsonwebtoken"); p == nil || p.Visibility != "public" || p.Status != "vulnerable" {
		t.Fatalf("an unscoped package from a mirror should stay public and catalogued: %+v", p)
	}
	if p := find(r, "npm", "@corp/a"); p == nil || p.Visibility != "private" {
		t.Fatalf("a scoped package from a non-public host should be private: %+v", p)
	}
}

func TestGoModulePrivacyHeuristics(t *testing.T) {
	cases := map[string]bool{
		"go.yaml.in/yaml/v3":              false, // vanity domain served by the public proxy
		"github.com/golang-jwt/jwt/v5":    false,
		"git.acme.internal/platform/keys": true,
		"gitlab.acme.com/team/lib":        true,
		"corp/tools":                      true,
		"10.0.0.5/x":                      true,
	}
	for mod, want := range cases {
		if got, why := goModulePrivacy(mod); got != want {
			t.Errorf("%s: private=%v (%s), want %v", mod, got, why, want)
		}
	}
}

func TestCoverageAndDevFlags(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"x","dependencies":{"jsonwebtoken":"9.0.2"},"devDependencies":{"node-forge":"1.3.1"}}`), 0o644)
	os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{"":{"name":"x"},
	  "node_modules/jsonwebtoken":{"version":"9.0.2","resolved":"https://registry.npmjs.org/jsonwebtoken/-/jsonwebtoken-9.0.2.tgz"},
	  "node_modules/node-forge":{"version":"1.3.1","dev":true,"resolved":"https://registry.npmjs.org/node-forge/-/node-forge-1.3.1.tgz"},
	  "node_modules/ms":{"version":"2.1.3","resolved":"https://registry.npmjs.org/ms/-/ms-2.1.3.tgz"}}}`), 0o644)
	os.MkdirAll(filepath.Join(dir, "web"), 0o755)
	os.WriteFile(filepath.Join(dir, "web", "package.json"), []byte(`{"name":"web","dependencies":{"left-pad":"1.3.0"}}`), 0o644)
	os.WriteFile(filepath.Join(dir, "web", "bun.lockb"), []byte("\x00bun-binary"), 0o644)
	os.WriteFile(filepath.Join(dir, "Cargo.toml"), []byte("[package]\nname = \"svc\"\n[dependencies]\nrustls = \"0.23\"\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "Cargo.lock"), []byte("[[package]]\nname = \"rustls\"\nversion = \"0.23.30\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"ring\"\nversion = \"0.17.14\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"), 0o644)
	cat, _ := parseCatalog([]byte(testCatalog))
	r := NewScanner(dir, cat).Run()
	if p := find(r, "npm", "node-forge"); p == nil || !p.Dev {
		t.Errorf("node-forge is a devDependency and should be dev: %+v", p)
	}
	if p := find(r, "npm", "jsonwebtoken"); p == nil || p.Dev {
		t.Errorf("jsonwebtoken is a runtime dependency: %+v", p)
	}
	npm := r.Coverage.Ecosystems["npm"]
	if npm == nil || npm.Manifests != 2 || npm.Locked != 1 || len(npm.Unlocked) != 1 || npm.Transitive < 1 || npm.DevOnly != 1 {
		t.Errorf("npm coverage wrong: %+v", npm)
	}
	if len(r.Coverage.Unsupported) != 1 || r.Coverage.Unsupported[0].File != "web/bun.lockb" {
		t.Errorf("bun binary lockfile should be listed as unsupported: %+v", r.Coverage.Unsupported)
	}
	up, _ := json.Marshal(r.Upload())
	if strings.Contains(string(up), "bun.lockb") || strings.Contains(string(up), "web/package.json") {
		t.Errorf("upload coverage must carry counts, not paths: %s", up)
	}
	if r.Upload().Coverage.UnsupportedKinds["npm (bun binary lockfile)"] != 1 {
		t.Errorf("upload coverage should count the bun lockfile: %+v", r.Upload().Coverage)
	}
	if p := find(r, "cargo", "rustls"); p == nil || p.Status != "vulnerable" {
		t.Errorf("rustls without aws-lc-rs runs on ring and has classical key exchange: %+v", p)
	}
}

func TestAsPublishedPackageAndEditableDot(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "setup.py"), []byte("from setuptools import setup\nsetup(name='signer')\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("-e .\npyjwt==2.8.0\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "sign.py"), []byte("from cryptography.hazmat.primitives.asymmetric import rsa\n"), 0o644)
	cat, _ := parseCatalog([]byte(testCatalog))
	s := NewScanner(dir, cat)
	s.As = "pypi:signer@1.0.0"
	r := s.Run()
	if p := find(r, "pypi", "signer"); p == nil || p.Status != "vulnerable" || p.Version != "1.0.0" || len(p.Evidence) == 0 {
		t.Fatalf("--as should make the folder the package and scan its source: %+v", p)
	}
	for _, p := range r.Packages {
		if p.Name == "-" || p.Name == "." {
			t.Errorf("`-e .` must not become a package named %q", p.Name)
		}
	}
	s2 := NewScanner(dir, cat)
	s2.As = "npm:@acme/kit@2.0.0"
	if p := find(s2.Run(), "npm", "@acme/kit"); p == nil || p.Version != "2.0.0" {
		t.Errorf("scoped npm --as not parsed: %+v", p)
	}
}

func TestImplementationsAndPublishedLayout(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "dist"), 0o755)
	os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"curvy","version":"1.0.0"}`), 0o644)
	// A pure-JS curve implementation: no crypto API call, only the field prime.
	os.WriteFile(filepath.Join(dir, "dist", "curve.js"), []byte("var p = new BN('fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f', 16);\n"), 0o644)
	cat, _ := parseCatalog([]byte(testCatalog))
	s := NewScanner(dir, cat)
	s.As = "npm:curvy@1.0.0"
	if p := find(s.Run(), "npm", "curvy"); p == nil || p.Status != "vulnerable" {
		t.Fatalf("a secp256k1 implementation shipped in dist/ should be found: %+v", p)
	}
	// In a repo scan, dist/ is build output and stays skipped.
	if p := find(NewScanner(dir, cat).Run(), "npm", "curvy"); p != nil && p.Status == "vulnerable" {
		t.Errorf("repo scans should still skip dist/: %+v", p)
	}
}

func TestHybridPackageIsPQAvailable(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"pq-lib","version":"1.0.0","dependencies":{"jsonwebtoken":"9.0.2"}}`), 0o644)
	os.WriteFile(filepath.Join(dir, "kem.js"), []byte("import { ml_kem768 } from './ml-kem.js';\n"), 0o644)
	cat, _ := parseCatalog([]byte(testCatalog))
	s := NewScanner(dir, cat)
	s.As = "npm:pq-lib@1.0.0"
	if p := find(s.Run(), "npm", "pq-lib"); p == nil || p.Status != "pq-optional" {
		t.Errorf("own post-quantum code plus a classical dependency is PQ-AVAIL: %+v", p)
	}
}

func TestHybridWithOwnClassicalStaysPQAvailable(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"ssh-lib","version":"1.0.0","dependencies":{"jsonwebtoken":"9.0.2"}}`), 0o644)
	os.WriteFile(filepath.Join(dir, "kex.js"), []byte("const algs = ['mlkem768x25519-sha256'];\nconst e = crypto.createECDH('prime256v1');\n"), 0o644)
	cat, _ := parseCatalog([]byte(testCatalog))
	s := NewScanner(dir, cat)
	s.As = "npm:ssh-lib@1.0.0"
	if p := find(s.Run(), "npm", "ssh-lib"); p == nil || p.Status != "pq-optional" {
		t.Errorf("own classical + post-quantum code with a classical dependency is still PQ-AVAIL: %+v", p)
	}
}

// Compiled NuGet packages are scanned through their metadata (tools/dotnet_meta.py writes it as .cs lines).
func TestDotnetMetadataLines(t *testing.T) {
	dir := t.TempDir()
	meta := strings.Join([]string{
		"System.Security.Cryptography.RSAParameters",       // a struct, not use of RSA by itself: no hit
		"System.Security.Cryptography.RSASignaturePadding", // no hit
		"System.Security.Cryptography.ECDiffieHellman",     // ECDH, not DH
		"System.Security.Cryptography.X509Certificates.X509Certificate2.GetECDsaPublicKey",
		"Org.BouncyCastle.Crypto.Engines.RsaBlindedEngine",
		`"RS256"`,
	}, "\n")
	os.MkdirAll(filepath.Join(dir, "lib", "net8.0"), 0o755)
	os.WriteFile(filepath.Join(dir, "lib", "net8.0", "Foo.dll.refs.cs"), []byte(meta), 0o644)
	res := scanSource(dir, dir)
	got := strings.Join(res.Algorithms(), ",")
	if got != "ECDH,ECDSA,RSA" {
		t.Fatalf("algorithms = %s, want ECDH,ECDSA,RSA", got)
	}
	for _, e := range res.Evidence {
		if strings.Contains(e.Match, "RSAParameters") || strings.Contains(e.Match, "Padding") {
			t.Fatalf("struct/padding names must not count as RSA use: %+v", e)
		}
	}
	plain := t.TempDir()
	os.WriteFile(filepath.Join(plain, "a.cs"), []byte("System.Security.Cryptography.RSAParameters p;\nSystem.Security.Cryptography.SHA256.HashData(x);"), 0o644)
	if st := scanSource(plain, plain).Status(); st != "clean" {
		t.Fatalf("hash-only assembly status = %s, want clean", st)
	}
}

func writeFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(body), 0o644)
	}
	return dir
}

func scanDir(t *testing.T, dir string) *Report {
	t.Helper()
	cat, _ := parseCatalog([]byte(testCatalog))
	return NewScanner(dir, cat).Run()
}

func TestYarnClassicAndBerry(t *testing.T) {
	pj := `{"name":"app","dependencies":{"jsonwebtoken":"^9.0.0"},"devDependencies":{"node-forge":"^1.3.0"}}`
	classic := writeFiles(t, map[string]string{"package.json": pj, "yarn.lock": `# yarn lockfile v1

jsonwebtoken@^9.0.0:
  version "9.0.2"
  resolved "https://registry.yarnpkg.com/jsonwebtoken/-/jsonwebtoken-9.0.2.tgz#abc"
  dependencies:
    jws "^3.2.2"

jws@^3.2.2:
  version "3.2.2"
  resolved "https://registry.yarnpkg.com/jws/-/jws-3.2.2.tgz#def"

node-forge@^1.3.0:
  version "1.3.1"
  resolved "https://registry.yarnpkg.com/node-forge/-/node-forge-1.3.1.tgz#ghi"
  dependencies:
    forge-helper "1.0.0"

forge-helper@1.0.0:
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/forge-helper/-/forge-helper-1.0.0.tgz"

"@corp/secret@^2.0.0":
  version "2.0.1"
  resolved "https://npm.corp.example/@corp/secret/-/secret-2.0.1.tgz"
`})
	r := scanDir(t, classic)
	if p := find(r, "npm", "jws"); p == nil || p.Version != "3.2.2" || p.Dev || p.Direct {
		t.Errorf("jws is a production transitive at 3.2.2: %+v", p)
	}
	if p := find(r, "npm", "forge-helper"); p == nil || !p.Dev {
		t.Errorf("forge-helper is only reached from a devDependency: %+v", p)
	}
	if p := find(r, "npm", "@corp/secret"); p == nil || p.Visibility != "private" {
		t.Errorf("scoped package from a corporate host is private: %+v", p)
	}
	if c := r.Coverage.Ecosystems["npm"]; c == nil || c.Locked != 1 || len(r.Coverage.Unsupported) != 0 {
		t.Errorf("yarn.lock should lock package.json: %+v %+v", c, r.Coverage.Unsupported)
	}

	berry := writeFiles(t, map[string]string{"package.json": pj, "yarn.lock": `__metadata:
  version: 8

"jsonwebtoken@npm:^9.0.0":
  version: 9.0.2
  resolution: "jsonwebtoken@npm:9.0.2"
  dependencies:
    jws: "npm:^3.2.2"
  languageName: node

"jws@npm:^3.2.2":
  version: 3.2.2
  resolution: "jws@npm:3.2.2"

"node-forge@npm:^1.3.0":
  version: 1.3.1
  resolution: "node-forge@npm:1.3.1"

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
`})
	r = scanDir(t, berry)
	if p := find(r, "npm", "jws"); p == nil || p.Version != "3.2.2" || p.Dev {
		t.Errorf("berry: jws is a production transitive at 3.2.2: %+v", p)
	}
	if p := find(r, "npm", "node-forge"); p == nil || !p.Dev || p.Version != "1.3.1" {
		t.Errorf("berry: node-forge stays dev at 1.3.1: %+v", p)
	}
}

func TestPnpmV6AndV9(t *testing.T) {
	pj := `{"name":"app","dependencies":{"jsonwebtoken":"^9.0.0"},"devDependencies":{"node-forge":"^1.3.0"}}`
	v6 := writeFiles(t, map[string]string{"package.json": pj, "pnpm-lock.yaml": `lockfileVersion: '6.0'

dependencies:
  jsonwebtoken:
    specifier: ^9.0.0
    version: 9.0.2

packages:

  /jsonwebtoken@9.0.2:
    resolution: {integrity: sha512-x}
    dependencies:
      jws: 3.2.2
    dev: false

  /jws@3.2.2:
    resolution: {integrity: sha512-y}
    dev: false

  /node-forge@1.3.1:
    resolution: {integrity: sha512-z}
    dev: true
`})
	r := scanDir(t, v6)
	if p := find(r, "npm", "jws"); p == nil || p.Version != "3.2.2" || p.Dev {
		t.Errorf("pnpm v6: jws prod 3.2.2: %+v", p)
	}
	if p := find(r, "npm", "node-forge"); p == nil || !p.Dev {
		t.Errorf("pnpm v6: node-forge dev: %+v", p)
	}
	v9 := writeFiles(t, map[string]string{"package.json": pj, "pnpm-lock.yaml": `lockfileVersion: '9.0'

packages:

  jsonwebtoken@9.0.2:
    resolution: {integrity: sha512-x}

  jws@3.2.2:
    resolution: {integrity: sha512-y}

  '@types/react@18.2.0':
    resolution: {integrity: sha512-w}

snapshots:

  jsonwebtoken@9.0.2:
    dependencies:
      jws: 3.2.2

  jws@3.2.2: {}

  '@types/react@18.2.0': {}
`})
	r = scanDir(t, v9)
	if p := find(r, "npm", "jws"); p == nil || p.Dev || p.Version != "3.2.2" {
		t.Errorf("pnpm v9: jws prod via snapshots: %+v", p)
	}
	if p := find(r, "npm", "@types/react"); p == nil || p.Version != "18.2.0" || !p.Dev {
		t.Errorf("pnpm v9: scoped name parsed, unreached so dev: %+v", p)
	}
}

func TestBunUvPipfileNugetGradle(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"js/package.json": `{"name":"js","dependencies":{"jsonwebtoken":"^9"}}`,
		"js/bun.lock": `{
  "lockfileVersion": 1,
  "packages": {
    "jsonwebtoken": ["jsonwebtoken@9.0.2", "", { "dependencies": { "jws": "^3.2.2" } }, "sha512-x"],
    "jws": ["jws@3.2.2", "", {}, "sha512-y"],
    "local-lib": ["local-lib@workspace:packages/local-lib", ],
  },
}`,
		"py/pyproject.toml": "[project]\nname = \"svc\"\ndependencies = [\"pyjwt\"]\n",
		"py/uv.lock": `version = 1

[[package]]
name = "svc"
version = "0.1.0"
source = { editable = "." }
dependencies = [
    { name = "pyjwt", extra = ["crypto"] },
]

[package.dev-dependencies]
dev = [
    { name = "pytest" },
]

[[package]]
name = "pyjwt"
version = "2.9.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [
    { name = "cryptography" },
]

[[package]]
name = "cryptography"
version = "43.0.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pytest"
version = "8.3.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "inhouse"
version = "1.0.0"
source = { registry = "https://pypi.corp.example/simple" }
`,
		"pipenv/Pipfile.lock": `{"_meta":{"sources":[{"name":"pypi","url":"https://pypi.org/simple"}]},
 "default":{"paramiko":{"version":"==3.5.0","index":"pypi"},"tool":{"git":"https://git.corp.example/tool.git"}},
 "develop":{"pytest":{"version":"==8.3.0","index":"pypi"}}}`,
		"dotnet/App.csproj": `<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Microsoft.IdentityModel.Tokens" Version="8.3.0" /></ItemGroup></Project>`,
		"dotnet/packages.lock.json": `{"version":1,"dependencies":{"net8.0":{
  "Microsoft.IdentityModel.Tokens":{"type":"Direct","requested":"[8.3.0, )","resolved":"8.3.0"},
  "Microsoft.IdentityModel.Logging":{"type":"Transitive","resolved":"8.3.0"},
  "Shared":{"type":"Project"}}}}`,
		"jvm/build.gradle.kts":          "dependencies {\n    implementation(\"com.nimbusds:nimbus-jose-jwt:9.40\")\n    testImplementation(\"org.junit.jupiter:junit-jupiter:5.10.0\")\n}\n",
		"jvm/gradle.lockfile":           "com.nimbusds:nimbus-jose-jwt:9.40=compileClasspath,runtimeClasspath\ncom.github.stephenc.jcip:jcip-annotations:1.0-1=runtimeClasspath\norg.junit.jupiter:junit-jupiter:5.10.0=testCompileClasspath,testRuntimeClasspath\nempty=annotationProcessor\n",
		"jvm/gradle/libs.versions.toml": "[versions]\nbc = \"1.78\"\n\n[libraries]\nbcprov = { module = \"org.bouncycastle:bcprov-jdk18on\", version.ref = \"bc\" }\n",
	})
	r := scanDir(t, dir)
	check := func(eco, name, ver string, dev bool, vis string) {
		t.Helper()
		p := find(r, eco, name)
		if p == nil {
			t.Errorf("%s:%s missing", eco, name)
			return
		}
		if (ver != "" && p.Version != ver) || p.Dev != dev || (vis != "" && p.Visibility != vis) {
			t.Errorf("%s:%s = version %q dev %v visibility %s; want %q %v %s", eco, name, p.Version, p.Dev, p.Visibility, ver, dev, vis)
		}
	}
	check("npm", "jws", "3.2.2", false, "public")
	check("npm", "local-lib", "", true, "private") // nothing depends on it: unreached means dev-only
	check("pypi", "cryptography", "43.0.0", false, "public")
	check("pypi", "pytest", "", true, "")
	check("pypi", "inhouse", "1.0.0", true, "private")
	check("pypi", "paramiko", "3.5.0", false, "public")
	check("pypi", "tool", "", false, "private")
	check("nuget", "microsoft.identitymodel.logging", "8.3.0", false, "public")
	check("nuget", "shared", "", false, "private")
	check("maven", "com.github.stephenc.jcip:jcip-annotations", "1.0-1", false, "public")
	check("maven", "org.junit.jupiter:junit-jupiter", "5.10.0", true, "")
	check("maven", "org.bouncycastle:bcprov-jdk18on", "1.78", false, "public")
	for _, eco := range []string{"npm", "nuget", "maven"} {
		if c := r.Coverage.Ecosystems[eco]; c == nil || c.Locked != c.Manifests {
			t.Errorf("%s manifests should all be locked: %+v", eco, c)
		}
	}
	if c := r.Coverage.Ecosystems["pypi"]; c == nil || c.Locked != 2 {
		t.Errorf("pyproject (uv) and Pipfile.lock should be locked: %+v", c)
	}
}

func TestPlatformTLSMarkers(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"a.go":            "package a\n// see https://example.com/docs\nimport \"crypto/tls\"\n",
		"b.py":            "# https://example.com\nimport requests\n",
		"c.js":            "const r = await fetch('https://api.example.com/v1');\n",
		"tests/d.spec.js": "await fetch('https://test.example.com');\n",
		"e.js":            "// docs: 'https://example.com'\nconst link = 'https://github.com/x/y/issues/1';\n",
		"d.txt":           "https://not-code.example.com",
	})
	res := scanSource(dir, dir)
	if len(res.TLS) != 3 {
		t.Fatalf("want 3 TLS markers (crypto/tls, requests, https literal), got %+v", res.TLS)
	}
	for _, e := range res.TLS {
		if strings.HasPrefix(strings.TrimSpace(e.Match), "//") || strings.HasPrefix(strings.TrimSpace(e.Match), "#") {
			t.Fatalf("comment lines must not count: %+v", e)
		}
	}
	if st := res.Status(); st != "clean" {
		t.Fatalf("TLS is not a crypto finding by itself: status %s", st)
	}
	quiet := writeFiles(t, map[string]string{"x.go": "package x\n// https://example.com\nfunc Add(a, b int) int { return a + b }\n"})
	if r := scanSource(quiet, quiet); len(r.TLS) != 0 {
		t.Fatalf("no TLS expected: %+v", r.TLS)
	}
}

func TestBelowSinceReleaseLines(t *testing.T) {
	node := "22.20.0 || 24.5.0"
	cases := map[string]bool{"20.18.0": true, "22.11.0": true, "22.20.0": false, "22": false, "23.11.0": true, "24.4.1": true, "24.5.0": false, "24": false, "25.1.0": false, "": false}
	for v, want := range cases {
		if got := belowSince(v, node); got != want {
			t.Errorf("belowSince(%q, node) = %v, want %v", v, got, want)
		}
	}
	if !belowSince("1.22.5", "1.24") || belowSince("1.24.1", "1.24") || !belowSince("21", "27") || belowSince("27", "27") || !belowSince("3.0.13", "3.5.0") {
		t.Error("single-threshold rules changed")
	}
}

const runtimeCatalog = `{"version": "t", "packages": [
  {"ecosystem": "system", "name": "node", "status": "partial", "algorithms": ["RSA","ECDSA","ECDH"], "pq_since": "22.20.0 || 24.5.0"},
  {"ecosystem": "system", "name": "java-jdk", "status": "partial", "algorithms": ["RSA","ECDSA"], "pq_since": "27"},
  {"ecosystem": "system", "name": "openssl", "status": "partial", "algorithms": ["RSA","ECDSA"], "pq_since": "3.5.0"},
  {"ecosystem": "npm", "name": "axios", "status": "clean", "algorithms": [], "pq_since": null, "tls": true}
]}`

func runtimeRow(t *testing.T, files map[string]string, name string) *ReportPackage {
	t.Helper()
	cat, err := parseCatalog([]byte(runtimeCatalog))
	if err != nil {
		t.Fatal(err)
	}
	r := NewScanner(writeFiles(t, files), cat).Run()
	for i := range r.Packages {
		if p := &r.Packages[i]; p.Ecosystem == "system" && p.Name == name {
			return p
		}
	}
	return nil
}

func TestRuntimeDetection(t *testing.T) {
	tlsJS := "const r = await fetch('https://api.example.com/v1');\n"
	// The deployed image wins over .nvmrc and engines; the final stage is what ships.
	p := runtimeRow(t, map[string]string{
		"package.json": `{"name":"svc","engines":{"node":">=18"}}`, "src/a.js": tlsJS, ".nvmrc": "v24.6.0\n",
		"Dockerfile": "ARG NODE=22.11.0\nFROM node:24-alpine AS build\nRUN npm ci\nFROM node:${NODE}-bookworm-slim\nCMD [\"node\",\"a.js\"]\n",
	}, "node")
	if p == nil || p.Version != "22.11.0" || p.Status != "vulnerable" || p.Manifest != "Dockerfile" || len(p.Evidence) != 1 {
		t.Fatalf("node 22.11.0 from the final Dockerfile stage should be classical: %+v", p)
	}
	if p := runtimeRow(t, map[string]string{"package.json": `{"name":"svc"}`, "a.js": tlsJS, "Dockerfile": "FROM node:24\n"}, "node"); p == nil || p.Status != "partial" {
		t.Fatalf("a floating node:24 tag is the newest 24.x: hybrid by default: %+v", p)
	}
	if p := runtimeRow(t, map[string]string{"package.json": `{"name":"svc","engines":{"node":">=22"}}`, "a.js": tlsJS}, "node"); p == nil || p.Version != "22.0.0" || p.Status != "vulnerable" {
		t.Fatalf("engines >=22 admits 22.0.0 (OpenSSL 3.0): %+v", p)
	}
	// Python follows the base image's OpenSSL.
	py := "import requests\n"
	if p := runtimeRow(t, map[string]string{"app.py": py, "Dockerfile": "FROM python:3.12-slim-bookworm\n"}, "openssl"); p == nil || p.Version != "3.0" || p.Status != "vulnerable" {
		t.Fatalf("bookworm ships OpenSSL 3.0: %+v", p)
	}
	if p := runtimeRow(t, map[string]string{"app.py": py, "Dockerfile": "FROM python:3.13-slim-trixie\n"}, "openssl"); p == nil || p.Status != "partial" {
		t.Fatalf("trixie ships OpenSSL 3.5: %+v", p)
	}
	if p := runtimeRow(t, map[string]string{"app.py": py, "Dockerfile": "FROM python:3.13\n"}, "openssl"); p == nil || p.Status != "unknown" || !strings.Contains(p.reason, "does not name") {
		t.Fatalf("a bare python tag doesn't name its distro: unknown, said plainly: %+v", p)
	}
	// Java: compile target is a minimum; the image is what runs.
	java := "import javax.net.ssl.SSLContext;\n"
	if p := runtimeRow(t, map[string]string{"pom.xml": "<project><properties><maven.compiler.release>21</maven.compiler.release></properties></project>", "src/A.java": java}, "java-jdk"); p == nil || p.Version != "21" || p.Status != "vulnerable" {
		t.Fatalf("java 21 TLS is classical by default: %+v", p)
	}
	if p := runtimeRow(t, map[string]string{"pom.xml": "<project/>", "src/A.java": java, "Dockerfile": "FROM eclipse-temurin:27-jre\n"}, "java-jdk"); p == nil || p.Status != "partial" {
		t.Fatalf("temurin 27 is hybrid by default: %+v", p)
	}
	// TLS with nothing declared: say so, don't guess.
	if p := runtimeRow(t, map[string]string{"package.json": `{"name":"svc"}`, "a.js": tlsJS}, "node"); p == nil || p.Status != "unknown" || !strings.Contains(p.reason, "not declared") {
		t.Fatalf("undeclared runtime should be unknown with a reason: %+v", p)
	}
	// A dependency that makes TLS connections brings the runtime into scope too; no TLS at all brings nothing.
	if p := runtimeRow(t, map[string]string{"package.json": `{"name":"svc","dependencies":{"axios":"1.7.0"}}`, ".nvmrc": "20\n"}, "node"); p == nil || p.Status != "vulnerable" || len(p.Via) != 1 {
		t.Fatalf("axios makes TLS connections: node 20 in scope: %+v", p)
	}
	if p := runtimeRow(t, map[string]string{"package.json": `{"name":"svc"}`, "a.js": "export const x = 1;\n", ".nvmrc": "20\n"}, "node"); p != nil {
		t.Fatalf("no TLS use: no runtime row: %+v", p)
	}
	// Development containers don't count.
	if p := runtimeRow(t, map[string]string{"package.json": `{"name":"svc"}`, "a.js": tlsJS, ".devcontainer/Dockerfile": "FROM node:24\n", ".nvmrc": "20.10.0"}, "node"); p == nil || p.Version != "20.10.0" {
		t.Fatalf(".devcontainer images are not production: %+v", p)
	}
}

func TestCatalogFetchCacheAndFallbacks(t *testing.T) {
	t.Setenv("PQINDEX_CACHE_DIR", t.TempDir())
	t.Setenv("PQINDEX_CATALOG_URL", "")
	body := `{"version":"t1","packages":[{"ecosystem":"npm","name":"node-forge","status":"vulnerable"},{"ecosystem":"npm","name":"left-pad","status":"clean"}]}`
	var hits, notModified int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Header().Set("ETag", `"v1"`)
		if r.Header.Get("If-None-Match") == `"v1"` {
			notModified++
			w.WriteHeader(304)
			return
		}
		io.WriteString(w, body)
	}))
	warn := func(string) {}
	o := catalogOpts{URL: srv.URL}

	c, err := loadCatalog(o, warn)
	if err != nil || len(c.Packages) < 2 || !strings.HasPrefix(c.Source, "fetched from") {
		t.Fatalf("first run should fetch: %v %q %d", err, c.Source, len(c.Packages))
	}
	c, _ = loadCatalog(o, warn)
	if notModified != 1 || !strings.HasPrefix(c.Source, "up to date") || c.Lookup("npm", "node-forge") == nil {
		t.Fatalf("second run should revalidate with a 304 and use the saved copy: %d %q", notModified, c.Source)
	}
	c, _ = loadCatalog(catalogOpts{URL: srv.URL, Offline: true}, warn)
	if hits != 2 || !strings.HasPrefix(c.Source, "saved copy") {
		t.Fatalf("--offline must not touch the network and should use the saved copy: hits=%d %q", hits, c.Source)
	}
	srv.Close()
	var warned []string
	c, _ = loadCatalog(o, func(m string) { warned = append(warned, m) })
	if !strings.Contains(c.Source, "could not reach") || c.Lookup("npm", "node-forge") == nil || len(warned) != 1 {
		t.Fatalf("an unreachable site should fall back to the saved copy with a warning: %q %v", c.Source, warned)
	}
	t.Setenv("PQINDEX_CACHE_DIR", t.TempDir()) // nothing saved
	c, _ = loadCatalog(o, warn)
	if !c.BuiltIn || c.Source != "built-in" {
		t.Fatalf("no network and no saved copy should use the built-in catalogue: %q", c.Source)
	}
	home := t.TempDir() // not this machine's installer config, which names a real site
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("AppData", home)
	if c, _ := loadCatalog(catalogOpts{}, warn); !c.BuiltIn {
		t.Fatalf("no URL anywhere should use the built-in catalogue")
	}
}

func TestSeveralVersionsInOneRepo(t *testing.T) {
	// A package that is post-quantum from 2.0, present at 2.1.0 (direct) and 1.4.0 (nested under another dependency).
	// Whichever order the lockfile lists them in, the old one must decide the status and both must be reported.
	for _, order := range [][2]string{{"2.1.0", "1.4.0"}, {"1.4.0", "2.1.0"}} {
		dir := writeFiles(t, map[string]string{
			"package.json": `{"name":"app","dependencies":{"pqlib":"^2.0.0","wrapper":"1.0.0"}}`,
			"package-lock.json": `{"lockfileVersion":3,"packages":{"":{"name":"app"},
"node_modules/pqlib":{"version":"` + order[0] + `"},
"node_modules/wrapper":{"version":"1.0.0","dependencies":{"pqlib":"^1.0.0"}},
"node_modules/wrapper/node_modules/pqlib":{"version":"` + order[1] + `"}}}`,
		})
		cat, _ := parseCatalog([]byte(`{"version":"t","packages":[{"ecosystem":"npm","name":"pqlib","status":"partial","pq_since":"2.0"}]}`))
		r := NewScanner(dir, cat).Run()
		p := find(r, "npm", "pqlib")
		if p == nil || p.Status != "vulnerable" || p.Version != "1.4.0" || strings.Join(p.Versions, ",") != "1.4.0,2.1.0" {
			t.Fatalf("order %v: want vulnerable decided by 1.4.0 with both versions, got %+v", order, p)
		}
		var up *UploadPackage
		for i, u := range r.Upload().Packages {
			if u.Name == "pqlib" {
				up = &r.Upload().Packages[i]
			}
		}
		if up == nil || up.Version != "1.4.0" || len(up.Versions) != 2 {
			t.Fatalf("order %v: upload must carry both versions, got %+v", order, up)
		}
	}
}

func TestSkippedFilesAreCountedAndReported(t *testing.T) {
	old := maxFiles
	maxFiles = 2
	defer func() { maxFiles = old }()
	dir := writeFiles(t, map[string]string{
		"main.go":     "package main\nimport \"crypto/rsa\"\n",
		"a.go":        "package main\n",
		"b.go":        "package main\n",
		"c.go":        "package main\n",
		"go.mod":      "module example.com/app\n",
		unfetchedFile: `{"over_size":["gen/huge.go"]}`,
	})
	fileCache = sync.Map{}
	r := scanDir(t, dir)
	src := r.Coverage.Source
	if src.FilesRead != 2 || src.Skipped[skipOverCount] != 2 || src.Skipped[skipNotFetched] != 1 {
		t.Fatalf("want 2 read, 2 past the count limit, 1 not downloaded; got %+v", src)
	}
	var out bytes.Buffer
	printSummary(&out, r, "r.json", "p.json")
	if !strings.Contains(out.String(), "3 not read") || !strings.Contains(out.String(), "not downloaded for the scan") {
		t.Fatalf("summary must say what was not read:\n%s", out.String())
	}
	if u := r.Upload(); u.Coverage.Source.SkippedTotal() != 3 {
		t.Fatalf("upload must carry the skipped counts: %+v", u.Coverage.Source)
	}
}

func TestLiteralGatesNeverDropAMatch(t *testing.T) {
	// Case-insensitive patterns and ^-anchored ones must still match through the gates.
	cases := map[string]string{
		"x.py": "import rsa\n",
		"y.js": "const r = FETCH('https://api.example.com')\n",
		"z.go": "package z\nimport \"crypto/ecdsa\"\n",
	}
	dir := writeFiles(t, cases)
	fileCache = sync.Map{}
	res := scanSource(dir, dir)
	if !res.Classical["RSA"] || !res.Classical["ECDSA"] || len(res.TLS) == 0 {
		t.Fatalf("gated scan missed a match: classical=%v tls=%v", res.Classical, res.TLS)
	}
	for _, p := range sourcePatterns {
		for _, l := range requiredLiterals(p.re.String()) {
			if l == "" {
				t.Fatalf("empty gate literal for %s", p.re)
			}
		}
	}
}

func TestDevDependenciesDoNotDecideStatus(t *testing.T) {
	// A published package whose only vulnerable dependency is a dev tool (eslint lists cypress) ships nothing classical.
	dir := writeFiles(t, map[string]string{
		"package.json": `{"name":"lib","version":"1.0.0","dependencies":{},"devDependencies":{"node-forge":"^1.3.0"}}`,
		"index.js":     "module.exports = 1\n",
	})
	cat, _ := parseCatalog([]byte(testCatalog))
	s := NewScanner(dir, cat)
	s.As = "npm:lib@1.0.0"
	r := s.Run()
	for _, p := range r.Packages {
		if p.PrivateReason == "this repository" && (p.Status == "vulnerable" || len(p.Via) > 0) {
			t.Fatalf("a dev dependency decided the status: %+v", p)
		}
	}
}

func TestPublishedPackageInheritsOnlyItsOwnRegistry(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"package.json": `{"name":"lib","version":"1.0.0"}`,
		"Cargo.toml":   "[package]\nname = \"lib-rs\"\nversion = \"0.1.0\"\n[dependencies]\nring = \"0.17\"\n",
		"index.js":     "module.exports = 1\n",
	})
	cat, _ := parseCatalog([]byte(`{"version":"t","packages":[{"ecosystem":"cargo","name":"ring","status":"vulnerable"}]}`))
	s := NewScanner(dir, cat)
	s.As = "npm:lib@1.0.0"
	for _, p := range s.Run().Packages {
		if p.PrivateReason == "this repository" && len(p.Via) > 0 {
			t.Fatalf("an npm package inherited a crate from a Cargo.toml it carries: %+v", p.Via)
		}
	}
}

func TestUpdateNoticeNamesANewerReleaseAndNeverDownloads(t *testing.T) {
	oldVer := version
	defer func() { version, latestSeen = oldVer, "" }()
	version = "0.1.1"
	var out strings.Builder
	latestSeen = "0.1.1"
	if updateNotice(&out) {
		t.Fatalf("same version must stay quiet, got %q", out.String())
	}
	latestSeen = "0.1.2"
	if !updateNotice(&out) || !strings.Contains(out.String(), "0.1.2") || !strings.Contains(out.String(), releasesURL) {
		t.Fatalf("want a notice naming 0.1.2 and the releases page, got %q", out.String())
	}
	t.Setenv("PQINDEX_NO_UPDATE", "1")
	out.Reset()
	if updateNotice(&out) {
		t.Fatalf("PQINDEX_NO_UPDATE must silence the notice")
	}
}

func TestPublishedPackagesJudgeOnlyTheirProductCode(t *testing.T) {
	files := map[string]string{
		"package.json":             `{"name":"schema","version":"1.0.0"}`,
		"src/index.js":             "module.exports = s => typeof s === 'string'\n",
		"src/tests/string.test.js": "const { generateKeyPairSync } = require('crypto'); generateKeyPairSync('rsa', {})\n",
		"src/roadmap.js":           "// TODO: ML-KEM support\nmodule.exports = 1\n",
		"fixtures-free/key.js":     "module.exports = 1\n",
	}
	dir := writeFiles(t, files)
	cat, _ := parseCatalog([]byte(`{"version":"t","packages":[]}`))
	s := NewScanner(dir, cat)
	s.As = "npm:schema@1.0.0"
	for _, p := range s.Run().Packages {
		if p.PrivateReason == "this repository" && p.Status != "clean" && p.Status != "none-found" {
			t.Fatalf("a test file's RSA or a comment's ML-KEM decided a published package: %s %+v", p.Status, p.Evidence)
		}
	}
	// The same tree as a repo still reports what its tests do (repos are judged on everything they hold).
	for _, p := range NewScanner(dir, cat).Run().Packages {
		if p.PrivateReason == "this repository" && p.Status != "vulnerable" {
			t.Fatalf("a repo scan should still see the test's RSA: %s", p.Status)
		}
	}
}

func TestHandRolledRSAAndKeyMaterialAreFound(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"rsa.js":          "function RSAKey() {}\nRSAKey.prototype.sign = function (h) { return this.n }\n",
		"keys.py":         "HEADER = '-----BEGIN RSA PRIVATE KEY-----'\n",
		"test/fixture.py": "K = '-----BEGIN EC PRIVATE KEY-----'\n",
	})
	res := scanSource(dir, dir)
	if !res.Classical["RSA"] || res.Classical["ECDSA"] {
		t.Fatalf("want RSA from the hand-rolled class and the PEM header, and no ECDSA from a test fixture: %v", res.Classical)
	}
}

func TestPkgInfoRequirementsAreReadForPublishedPyPIPackages(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"PKG-INFO":           "Metadata-Version: 2.1\nName: fabric\nVersion: 3.2.2\nRequires-Dist: invoke>=2.0\nRequires-Dist: paramiko (>=2.4)\nRequires-Dist: pytest; extra == \"testing\"\n\nLong description mentioning Requires-Dist: nothing\n",
		"setup.py":           "from setuptools import setup\nsetup(name='fabric')\n",
		"fabric/__init__.py": "import paramiko\n",
	})
	cat, _ := parseCatalog([]byte(`{"version":"t","packages":[{"ecosystem":"pypi","name":"paramiko","status":"vulnerable"}]}`))
	s := NewScanner(dir, cat)
	s.As = "pypi:fabric@3.2.2"
	var names []string
	for _, p := range s.Run().Packages {
		if p.Ecosystem == "pypi" && p.PrivateReason != "this repository" {
			names = append(names, p.Name)
		}
		if p.PrivateReason == "this repository" && (p.Status != "vulnerable" || len(p.Via) != 1) {
			t.Fatalf("fabric should inherit RSA/ECC from paramiko: %s via %v", p.Status, p.Via)
		}
	}
	sort.Strings(names)
	if strings.Join(names, ",") != "invoke,paramiko" {
		t.Fatalf("want the two required packages and not the test extra: %v", names)
	}
}

func TestNewDetections(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	dir := writeFiles(t, map[string]string{
		"src/Keys.java":      "class K { void k() throws Exception {\n  KeyPairGenerator g = KeyPairGenerator.getInstance(\n      \"RSA\");\n} }\n",
		"infra/kms.tf":       "resource \"aws_kms_key\" \"k\" {\n  customer_master_key_spec = \"RSA_2048\"\n}\n",
		"config/auth.yaml":   "jwt:\n  algorithm: ES256\n",
		"deploy/nginx.conf":  "ssl_ecdh_curve X25519MLKEM768:X25519;\n",
		"certs/server.key":   pemKey,
		"keys/deploy.pub":    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA deploy@ci\n",
		"ios/Sign.swift":     "let attrs = [kSecAttrKeyType: kSecAttrKeyTypeRSA]\n",
		"app/lib/sign.dart":  "final algo = Ed25519();\n",
		"scripts/mk.sh":      "ssh-keygen -t ecdsa -f id\n",
		"src/cipher.py":      "MODE = 'aes-128-gcm'\nLEGACY = 'des-ede3-cbc'\n",
		"src/a.js":           "crypto.generateKeyPairSync('rsa', {})\n",
		"src/b.js":           "crypto.generateKeyPairSync('rsa', {})\ncrypto.generateKeyPairSync('rsa', {})\n",
		"dist/bundle.js":     "x()\n",
		".github/run.sh":     "echo hi\n",
		"fixtures/sample.py": "import os\n",
		"package-lock.json":  "{\"alg\": \"RS256\"}\n",
	})
	res := scanSource(dir, dir)
	for _, a := range []string{"RSA", "ECDSA", "EdDSA"} {
		if !res.Classical[a] {
			t.Errorf("missing %s: %v", a, res.Classical)
		}
	}
	if !res.PQ {
		t.Error("the nginx hybrid group should be a post-quantum marker")
	}
	if c := res.Counts["RSA"]; c == nil || c.Places < 4 || c.Files < 4 { // Java (2 lines), kms.tf, Swift, a.js, b.js twice
		t.Errorf("RSA should be counted everywhere, not just the evidence examples: %+v", c)
	}
	if res.Notes["AES-128"] == nil || res.Notes["3DES"] == nil {
		t.Errorf("symmetric notes missing: %v", res.Notes)
	}
	if res.SkippedFolders["build_output"] != 1 || res.SkippedFolders["hidden"] != 1 || res.SkippedFolders["fixtures"] != 1 {
		t.Errorf("skipped folders not counted: %v", res.SkippedFolders)
	}
	if res.Config < 5 {
		t.Errorf("config, key and certificate files should be read and counted apart: %d", res.Config)
	}
	for _, e := range res.Evidence {
		if strings.Contains(e.Match, "MIG") || strings.Contains(e.File, "package-lock.json") {
			t.Errorf("evidence must not hold key material or lockfile matches: %+v", e)
		}
	}

	// Symmetric notes never decide a status; config alone isn't code.
	only := writeFiles(t, map[string]string{"settings.yaml": "cipher: aes-128-gcm\n", "app.py": "MODE = 'aes-128-gcm'\n"})
	r := scanSource(only, only)
	if r.Status() != "clean" || r.Files != 1 || r.Config != 1 {
		t.Errorf("want clean with 1 code and 1 config file: %s %d %d", r.Status(), r.Files, r.Config)
	}
}

func TestResolveTreesWithoutLockfiles(t *testing.T) {
	t.Setenv("PQINDEX_CACHE_DIR", t.TempDir())
	pypi := map[string]string{
		"/requests/json":                 `{"releases":{"1.0":[{"yanked":false}],"2.31.0":[{"yanked":false}],"2.32.0rc1":[{"yanked":false}],"2.32.3":[{"yanked":true}]}}`,
		"/requests/2.31.0/json":          `{"info":{"requires_dist":["urllib3>=1.21","charset-normalizer (<4,>=2)","PySocks!=1.5.7,>=1.5.6; extra == 'socks'","win-inet-pton; sys_platform == \"win32\" and python_version >= \"3.8\""]}}`,
		"/urllib3/json":                  `{"releases":{"2.2.1":[{"yanked":false}]}}`,
		"/urllib3/2.2.1/json":            `{"info":{"requires_dist":null}}`,
		"/charset-normalizer/json":       `{"releases":{"3.3.2":[{"yanked":false}],"4.0.0":[{"yanked":false}]}}`,
		"/charset-normalizer/3.3.2/json": `{"info":{"requires_dist":[]}}`,
	}
	pom := func(body string) string { return `<project>` + body + `</project>` }
	maven := map[string]string{
		"/com/a/app/1.0/app-1.0.pom": pom(`<parent><groupId>com.a</groupId><artifactId>parent</artifactId><version>1</version></parent>
			<artifactId>app</artifactId><dependencies>
			<dependency><groupId>com.x</groupId><artifactId>lib</artifactId><version>${lib.version}</version>
			  <exclusions><exclusion><groupId>com.e</groupId><artifactId>excluded</artifactId></exclusion></exclusions></dependency>
			<dependency><groupId>com.c</groupId><artifactId>c</artifactId></dependency>
			<dependency><groupId>com.t</groupId><artifactId>test</artifactId><version>1</version><scope>test</scope></dependency>
			<dependency><groupId>com.o</groupId><artifactId>opt</artifactId><version>1</version><optional>true</optional></dependency>
			</dependencies>`),
		"/com/a/parent/1/parent-1.pom": pom(`<groupId>com.a</groupId><artifactId>parent</artifactId><version>1</version>
			<properties><lib.version>2.0</lib.version></properties>
			<dependencyManagement><dependencies><dependency><groupId>com.b</groupId><artifactId>bom</artifactId><version>5</version><type>pom</type><scope>import</scope></dependency></dependencies></dependencyManagement>`),
		"/com/b/bom/5/bom-5.pom": pom(`<groupId>com.b</groupId><artifactId>bom</artifactId><version>5</version>
			<dependencyManagement><dependencies><dependency><groupId>com.c</groupId><artifactId>c</artifactId><version>3.0</version></dependency></dependencies></dependencyManagement>`),
		"/com/x/lib/2.0/lib-2.0.pom": pom(`<groupId>com.x</groupId><artifactId>lib</artifactId><version>2.0</version><dependencies>
			<dependency><groupId>com.c</groupId><artifactId>c</artifactId><version>9.9</version></dependency>
			<dependency><groupId>com.e</groupId><artifactId>excluded</artifactId><version>1</version></dependency>
			<dependency><groupId>com.r</groupId><artifactId>runtime-dep</artifactId><version>4</version><scope>runtime</scope></dependency></dependencies>`),
		"/com/c/c/3.0/c-3.0.pom":                 pom(`<groupId>com.c</groupId><artifactId>c</artifactId><version>3.0</version>`),
		"/com/r/runtime-dep/4/runtime-dep-4.pom": pom(`<groupId>com.r</groupId><artifactId>runtime-dep</artifactId><version>4</version>`),
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if b, ok := pypi[strings.TrimPrefix(r.URL.Path, "/pypi")]; ok && strings.HasPrefix(r.URL.Path, "/pypi/") {
			w.Write([]byte(b))
			return
		}
		if b, ok := maven[strings.TrimPrefix(r.URL.Path, "/maven2")]; ok {
			w.Write([]byte(b))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	pypiBase, mavenBase = srv.URL+"/pypi/", srv.URL+"/maven2/"
	mirror, google := mavenMirror, googleMaven
	mavenMirror, googleMaven = "", ""
	t.Setenv("PQINDEX_CACHE_DIR", t.TempDir())
	defer func() {
		pypiBase, mavenBase = "https://pypi.org/pypi/", "https://repo1.maven.org/maven2/"
		mavenMirror, googleMaven = mirror, google
	}()

	dir := writeFiles(t, map[string]string{
		"requirements.txt": "requests>=2.0\n",
		"pom.xml":          `<project><groupId>org.me</groupId><artifactId>svc</artifactId><version>1</version><dependencies><dependency><groupId>com.a</groupId><artifactId>app</artifactId><version>1.0</version></dependency></dependencies></project>`,
	})
	cat, _ := parseCatalog([]byte(`{"version":"t","packages":[]}`))
	s := NewScanner(dir, cat)
	s.Resolve = true
	r := s.Run()
	got := map[string]string{}
	for _, p := range r.Packages {
		got[p.Ecosystem+":"+p.Name] = p.Version
	}
	want := map[string]string{"pypi:requests": "2.31.0", "pypi:urllib3": "2.2.1", "pypi:charset-normalizer": "3.3.2",
		"maven:com.x:lib": "2.0", "maven:com.c:c": "3.0", "maven:com.r:runtime-dep": "4"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: want %s, got %q", k, v, got[k])
		}
	}
	for _, k := range []string{"pypi:pysocks", "pypi:win-inet-pton", "maven:com.t:test", "maven:com.o:opt", "maven:com.e:excluded"} {
		if _, ok := got[k]; ok {
			t.Errorf("%s should not be in the tree (extra, other platform, test scope, optional or excluded)", k)
		}
	}
	for _, eco := range []string{"pypi", "maven"} {
		if c := r.Coverage.Ecosystems[eco]; c == nil || c.Resolved != 1 {
			t.Errorf("%s manifest should count as resolved: %+v", eco, c)
		}
	}
}

func TestMorePackageManagers(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"app/pubspec.yaml":     "name: app\ndependencies:\n  http: ^1.2.0\n",
		"app/pubspec.lock":     "packages:\n  http:\n    dependency: \"direct main\"\n    description:\n      name: http\n      url: \"https://pub.dev\"\n    source: hosted\n    version: \"1.2.1\"\n  pointycastle:\n    dependency: transitive\n    description:\n      name: pointycastle\n      url: \"https://pub.dev\"\n    source: hosted\n    version: \"3.9.1\"\n  mylib:\n    dependency: \"direct main\"\n    description:\n      path: \"../mylib\"\n    source: path\n    version: \"0.0.1\"\n  lints:\n    dependency: \"direct dev\"\n    description:\n      name: lints\n      url: \"https://pub.dev\"\n    source: hosted\n    version: \"3.0.0\"\nsdks:\n  dart: \">=3.0.0 <4.0.0\"\n",
		"svc/mix.exs":          "defp deps do [{:jose, \"~> 1.11\"}] end\n",
		"svc/mix.lock":         "%{\n  \"jose\": {:hex, :jose, \"1.11.10\", \"abc\", [:mix], [], \"hexpm\", \"def\"},\n  \"priv\": {:git, \"https://git.example.com/priv.git\", \"0123\", []},\n}\n",
		"ios/Podfile":          "pod 'Alamofire'\n",
		"ios/Podfile.lock":     "PODS:\n  - Alamofire (5.8.1)\n  - Firebase/Core (10.20.0):\n    - Firebase/CoreOnly\n  - Local (1.0)\n\nDEPENDENCIES:\n  - Alamofire\n\nEXTERNAL SOURCES:\n  Local:\n    :path: \"../Local\"\n",
		"mac/Package.swift":    "// swift-tools-version:5.9\n",
		"mac/Package.resolved": `{"pins":[{"identity":"swift-crypto","kind":"remoteSourceControl","location":"https://github.com/apple/swift-crypto.git","state":{"revision":"x","version":"3.3.0"}}],"version":2}`,
		"native/conan.lock":    `{"version":"0.5","requires":["openssl/3.0.13#abc%1700000000","zlib/1.3.1#def"],"build_requires":["cmake/3.28.1"]}`,
		"cpp/vcpkg.json":       `{"name":"x","dependencies":["curl",{"name":"openssl"}],"overrides":[{"name":"openssl","version":"3.2.1"}]}`,
	})
	cat, _ := parseCatalog([]byte(`{"version":"t","packages":[{"ecosystem":"system","name":"openssl","status":"partial","pq_since":"3.5.0","algorithms":["RSA"]}]}`))
	r := NewScanner(dir, cat).Run()
	got := map[string]ReportPackage{}
	for _, p := range r.Packages {
		got[p.Ecosystem+":"+p.Name] = p
	}
	want := map[string]string{"pub:http": "1.2.1", "pub:pointycastle": "3.9.1", "hex:jose": "1.11.10", "cocoapods:Alamofire": "5.8.1",
		"cocoapods:Firebase": "10.20.0", "swiftpm:github.com/apple/swift-crypto": "3.3.0", "conan:openssl": "3.0.13", "conan:zlib": "1.3.1",
		"vcpkg:openssl": "3.2.1"}
	for k, v := range want {
		if got[k].Version != v || got[k].Visibility != "public" {
			t.Errorf("%s: want public %s, got %+v", k, v, got[k].Version)
		}
	}
	for _, k := range []string{"pub:mylib", "hex:priv", "cocoapods:Local"} {
		if got[k].Visibility != "private" {
			t.Errorf("%s should be private (path or git source): %q", k, got[k].Visibility)
		}
	}
	if !got["pub:lints"].Dev || !got["conan:cmake"].Dev {
		t.Error("dev dependencies (pub direct dev, conan build_requires) should be marked dev")
	}
	if got["conan:openssl"].Status != "vulnerable" || got["vcpkg:openssl"].Status != "vulnerable" {
		t.Errorf("a bundled OpenSSL below 3.5 should follow the OpenSSL rule: %s %s", got["conan:openssl"].Status, got["vcpkg:openssl"].Status)
	}
	if c := r.Coverage.Ecosystems["vcpkg"]; c == nil || c.Locked != 0 {
		t.Errorf("vcpkg has no lockfile: %+v", c)
	}
}

func TestDevOnlyWhereManifestsCantSay(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"go.mod":       "module example.com/app\n\ngo 1.22\n\nrequire (\n\tgithub.com/used/lib v1.0.0\n\tgopkg.in/check.v1 v1.0.0\n)\n",
		"main.go":      "package main\n\nimport (\n\t\"fmt\"\n\tlib \"github.com/used/lib/sub\"\n)\n\nfunc main() { fmt.Println(lib.X) }\n",
		"main_test.go": "package main\n\nimport \"gopkg.in/check.v1\"\n",
	})
	cat, _ := parseCatalog([]byte(`{"version":"t","packages":[]}`))
	got := map[string]bool{}
	for _, p := range NewScanner(dir, cat).Run().Packages {
		got[p.Name] = p.Dev
	}
	if got["github.com/used/lib"] || !got["gopkg.in/check.v1"] {
		t.Errorf("want the imported module in production and the test-only one dev: %v", got)
	}

	py := writeFiles(t, map[string]string{
		"PKG-INFO":             "Metadata-Version: 2.1\nName: requests\nVersion: 2.32.3\nRequires-Dist: urllib3>=1.21\n\n",
		"requirements-dev.txt": "trustme\npytest\n",
		"src/requests/api.py":  "def get(url): pass\n",
	})
	s := NewScanner(py, cat)
	s.As = "pypi:requests@2.32.3"
	dev := map[string]bool{}
	for _, p := range s.Run().Packages {
		dev[p.Name] = p.Dev
	}
	if dev["urllib3"] || !dev["trustme"] || !dev["pytest"] {
		t.Errorf("a published package ships what PKG-INFO lists; its requirements files are for developers: %v", dev)
	}
}

func TestResolveNuGetTrees(t *testing.T) {
	t.Setenv("PQINDEX_CACHE_DIR", t.TempDir())
	spec := func(groups string) string {
		return `<?xml version="1.0"?><package><metadata><dependencies>` + groups + `</dependencies></metadata></package>`
	}
	files := map[string]string{
		"/a/1.0.0/a.nuspec":               spec(`<group targetFramework="net462"><dependency id="Old" version="1.0.0" /></group><group targetFramework="net8.0"><dependency id="Shared" version="2.0.0" /></group>`),
		"/b/1.0.0/b.nuspec":               spec(`<group targetFramework=".NETStandard2.0"><dependency id="Mid" version="[1.0.0, )" /></group>`),
		"/mid/1.0.0/mid.nuspec":           spec(`<group targetFramework="netstandard2.0"><dependency id="Shared" version="3.1.0" /></group>`),
		"/shared/2.0.0/shared.nuspec":     spec(``),
		"/shared/3.1.0/shared.nuspec":     spec(`<group targetFramework="netstandard2.0"><dependency id="OnlyIn31" version="1.0.0" /></group>`),
		"/onlyin31/1.0.0/onlyin31.nuspec": spec(``),
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if b, ok := files[r.URL.Path]; ok {
			w.Write([]byte(b))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	nugetBase = srv.URL + "/"
	defer func() { nugetBase = "https://api.nuget.org/v3-flatcontainer/" }()
	dir := writeFiles(t, map[string]string{
		"app.csproj":               `<Project><ItemGroup><PackageReference Include="A" Version="1.0.0" /><PackageReference Include="B" /></ItemGroup></Project>`,
		"Directory.Packages.props": `<Project><ItemGroup><PackageVersion Include="B" Version="1.0.0" /></ItemGroup></Project>`,
	})
	cat, _ := parseCatalog([]byte(`{"version":"t","packages":[]}`))
	s := NewScanner(dir, cat)
	s.Resolve = true
	r := s.Run()
	got := map[string]string{}
	for _, p := range r.Packages {
		got[p.Name] = p.Version
	}
	want := map[string]string{"a": "1.0.0", "b": "1.0.0", "mid": "1.0.0", "shared": "3.1.0", "onlyin31": "1.0.0"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: want %s, got %q (all: %v)", k, v, got[k], got)
		}
	}
	if _, ok := got["old"]; ok {
		t.Error("the .NET Framework group should lose to net8.0")
	}
	if c := r.Coverage.Ecosystems["nuget"]; c == nil || c.Resolved != 1 {
		t.Errorf("the project should count as resolved: %+v", c)
	}
}
