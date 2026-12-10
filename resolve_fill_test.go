package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeRegistries serves Maven (two repositories: a mirror and Central), PyPI and NuGet bodies by path prefix, and
// counts requests per prefix.
func fakeRegistries(t *testing.T, bodies map[string]string, status map[string]int) (*httptest.Server, map[string]int) {
	hits := map[string]int{}
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[strings.SplitN(strings.TrimPrefix(r.URL.Path, "/"), "/", 2)[0]]++
		mu.Unlock()
		if c, ok := status[r.URL.Path]; ok {
			w.WriteHeader(c)
			return
		}
		if b, ok := bodies[r.URL.Path]; ok {
			w.Write([]byte(b))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("PQINDEX_CACHE_DIR", t.TempDir())
	saved := []string{mavenBase, mavenMirror, googleMaven, pypiBase, nugetBase}
	mavenMirror, mavenBase, googleMaven = srv.URL+"/mirror/", srv.URL+"/central/", srv.URL+"/google/"
	pypiBase, nugetBase = srv.URL+"/pypi/", srv.URL+"/nuget/"
	t.Cleanup(func() {
		mavenBase, mavenMirror, googleMaven, pypiBase, nugetBase = saved[0], saved[1], saved[2], saved[3], saved[4]
		mvnMu.Lock()
		mvnCache = map[string]*mvnEffective{}
		mvnMu.Unlock()
		mvnMissing, pyMissing, nugetMissing = sync.Map{}, sync.Map{}, sync.Map{}
	})
	return srv, hits
}

func resolveDir(t *testing.T, files map[string]string) (*Report, map[string]string) {
	t.Helper()
	cat, _ := parseCatalog([]byte(`{"version":"t","packages":[]}`))
	s := NewScanner(writeFiles(t, files), cat)
	s.Resolve = true
	r := s.Run()
	got := map[string]string{}
	for _, p := range r.Packages {
		got[p.Ecosystem+":"+p.Name] = p.Version
	}
	return r, got
}

func TestMavenMirrorGradleVersionsAndMissingArtifacts(t *testing.T) {
	pom := func(g, a, v, body string) string {
		return `<?xml version="1.0" encoding="ISO-8859-1"?><project><groupId>` + g + `</groupId><artifactId>` + a +
			`</artifactId><version>` + v + `</version>` + body + "<description>caf\xe9</description></project>"
	}
	bodies := map[string]string{
		// on the mirror only: Central must never be asked
		"/mirror/com/x/lib/2.0/lib-2.0.pom":    pom("com.x", "lib", "2.0", `<dependencies><dependency><groupId>com.y</groupId><artifactId>dep</artifactId><version>[1.0,2.0)</version></dependency></dependencies>`),
		"/mirror/com/y/dep/maven-metadata.xml": `<metadata><versioning><versions><version>1.0</version><version>1.5</version><version>1.9-rc1</version><version>2.0</version></versions></versioning></metadata>`,
		"/mirror/com/y/dep/1.5/dep-1.5.pom":    pom("com.y", "dep", "1.5", ""),
		"/mirror/org/springframework/boot/spring-boot-dependencies/3.2.0/spring-boot-dependencies-3.2.0.pom": pom("org.springframework.boot", "spring-boot-dependencies", "3.2.0",
			`<dependencyManagement><dependencies><dependency><groupId>com.s</groupId><artifactId>starter</artifactId><version>3.2.0</version></dependency></dependencies></dependencyManagement>`),
		"/mirror/com/s/starter/3.2.0/starter-3.2.0.pom":     pom("com.s", "starter", "3.2.0", ""),
		"/mirror/com/v/var/1.4/var-1.4.pom":                 pom("com.v", "var", "1.4", ""),
		"/mirror/com/k/fromsrc/7.1/fromsrc-7.1.pom":         pom("com.k", "fromsrc", "7.1", ""),
		"/mirror/com/d/dyn/maven-metadata.xml":              `<metadata><versioning><versions><version>4.1</version><version>4.13.2</version><version>5.0</version></versions></versioning></metadata>`,
		"/mirror/com/d/dyn/4.13.2/dyn-4.13.2.pom":           pom("com.d", "dyn", "4.13.2", ""),
		"/mirror/com/n/nover/maven-metadata.xml":            `<metadata><versioning><versions><version>1.0</version><version>3.0</version></versions></versioning></metadata>`,
		"/mirror/com/n/nover/3.0/nover-3.0.pom":             pom("com.n", "nover", "3.0", ""),
		"/google/androidx/core/core/1.12.0/core-1.12.0.pom": pom("androidx.core", "core", "1.12.0", ""),
	}
	_, hits := fakeRegistries(t, bodies, nil)
	r, got := resolveDir(t, map[string]string{
		"gradle.properties":                    "varVersion=1.4\n",
		"buildSrc/src/main/kotlin/Versions.kt": "object Versions { const val fromSrc = \"7.1\" }\n",
		"build.gradle": `plugins { id 'org.springframework.boot' version '3.2.0' }
group = 'com.me.app'
dependencies {
  implementation 'com.x:lib:2.0'
  implementation 'com.s:starter'
  implementation "com.v:var:$varVersion"
  implementation "com.k:fromsrc:${Versions.fromSrc}"
  implementation 'com.d:dyn:4.+'
  implementation 'androidx.core:core:1.12.0@aar'
  implementation group: 'com.n', name: 'nover'
  implementation 'com.me.app:sibling'
  implementation 'com.gone:jcenter-only:1.0'
}`,
	})
	want := map[string]string{"maven:com.x:lib": "2.0", "maven:com.y:dep": "1.5", "maven:com.s:starter": "3.2.0", "maven:com.v:var": "1.4",
		"maven:com.k:fromsrc": "7.1", "maven:com.d:dyn": "4.13.2", "maven:androidx.core:core": "1.12.0", "maven:com.n:nover": "3.0"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: want %s, got %q", k, v, got[k])
		}
	}
	if c := r.Coverage.Ecosystems["maven"]; c == nil || c.Resolved != 1 {
		t.Errorf("an artifact in no repository and the build's own module should not stop the tree: %+v", c)
	}
	for _, p := range r.Packages {
		if p.Name == "com.me.app:sibling" && p.Visibility != "private" {
			t.Errorf("a versionless dependency in the build's own group is one of its modules: %+v", p)
		}
	}
	if hits["central"] > 1 { // only the artifact no repository has reaches Central
		t.Errorf("Central asked %d times; the mirror has everything else", hits["central"])
	}
}

func TestMavenCentralRateLimitPausesIt(t *testing.T) {
	_, hits := fakeRegistries(t, nil, map[string]int{"/central/com/a/a/1/a-1.pom": 429})
	if _, err := mvnGet("com.a", "com/a/a/1/a-1.pom", true); err == nil {
		t.Fatal("want an error")
	}
	if !centralPaused() {
		t.Fatal("a 429 from Central should pause it")
	}
	mvnGet("com.b", "com/b/b/1/b-1.pom", true)
	if hits["central"] != 1 {
		t.Errorf("Central asked %d times; want 1 (no retries, then paused)", hits["central"])
	}
}

func TestPyPIEdgeCasesAndCompiledRequirements(t *testing.T) {
	bodies := map[string]string{
		"/pypi/betaonly/json":          `{"releases":{"1.0.0b9":[{"yanked":false}],"1.0.0b10":[{"yanked":false}]}}`,
		"/pypi/betaonly/1.0.0b10/json": `{"info":{"requires_dist":[]}}`,
		"/pypi/pil/json":               `{"releases":{"1.1.7":[]}}`,
	}
	fakeRegistries(t, bodies, nil)
	r, got := resolveDir(t, map[string]string{
		"requirements.txt": "betaonly\npil\nabc\npip install numpy==1.26.4\n",
		"tools/requirements.txt": "# This file is autogenerated by pip-compile with Python 3.12\n" +
			"jinja2==3.0.3 \\\n    --hash=sha256:aaa \\\n    --hash=sha256:bbb\n    # via -r requirements.in\n" +
			"markupsafe==2.0.1 \\\n    --hash=sha256:ccc\n    # via jinja2\n",
	})
	if got["pypi:betaonly"] != "1.0.0b10" {
		t.Errorf("a package with only pre-releases gets its newest one: %q", got["pypi:betaonly"])
	}
	if got["pypi:jinja2"] != "3.0.3" || got["pypi:markupsafe"] != "2.0.1" {
		t.Errorf("hashes must not leak into versions: %q %q", got["pypi:jinja2"], got["pypi:markupsafe"])
	}
	c := r.Coverage.Ecosystems["pypi"]
	if c == nil || c.Locked != 1 || c.Resolved != 1 {
		t.Errorf("want the compiled file locked and the other resolved (names not on PyPI left out): %+v", c)
	}
}

func TestNuGetFloatingPropertiesAndSDKPackages(t *testing.T) {
	bodies := map[string]string{
		"/nuget/a.lib/index.json":                 `{"versions":["1.0.0","1.4.2","1.5.0-beta","2.0.0"]}`,
		"/nuget/a.lib/1.4.2/a.lib.nuspec":         `<package><metadata><id>A.Lib</id></metadata></package>`,
		"/nuget/b.prop/3.1.0/b.prop.nuspec":       `<package><metadata><id>B.Prop</id></metadata></package>`,
		"/nuget/c.central/6.0.0/c.central.nuspec": `<package><metadata><id>C.Central</id></metadata></package>`,
	}
	fakeRegistries(t, bodies, nil)
	r, got := resolveDir(t, map[string]string{
		"Directory.Build.props":   `<Project><PropertyGroup><BPropVersion>3.1.0</BPropVersion></PropertyGroup></Project>`,
		"Directory.Build.targets": `<Project><ItemGroup><PackageReference Update="C.Central" Version="6.0.0" /></ItemGroup></Project>`,
		"app/App.csproj": `<Project><ItemGroup>
  <PackageReference Include="A.Lib" Version="1.*" />
  <PackageReference Include="B.Prop" Version="$(BPropVersion)" />
  <PackageReference Include="C.Central" />
  <PackageReference Include="Microsoft.AspNetCore.App" />
</ItemGroup></Project>`,
	})
	want := map[string]string{"nuget:a.lib": "1.4.2", "nuget:b.prop": "3.1.0", "nuget:c.central": "6.0.0"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: want %s, got %q", k, v, got[k])
		}
	}
	if c := r.Coverage.Ecosystems["nuget"]; c == nil || c.Resolved != 1 {
		t.Errorf("nuget manifest should count as resolved: %+v", c)
	}
}

func TestDefaultResolveSendsOnlyCatalogueNames(t *testing.T) {
	var asked []string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.URL.Path)
		mu.Unlock()
		switch r.URL.Path {
		case "/pypi/requests/json":
			w.Write([]byte(`{"releases":{"2.31.0":[{"yanked":false}]}}`))
		case "/pypi/requests/2.31.0/json":
			w.Write([]byte(`{"info":{"requires_dist":["urllib3"]}}`))
		case "/pypi/urllib3/json":
			w.Write([]byte(`{"releases":{"2.2.1":[{"yanked":false}]}}`))
		case "/pypi/urllib3/2.2.1/json":
			w.Write([]byte(`{"info":{"requires_dist":[]}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	t.Setenv("PQINDEX_CACHE_DIR", t.TempDir())
	saved := pypiBase
	pypiBase = srv.URL + "/pypi/"
	defer func() { pypiBase = saved }()

	cat, _ := parseCatalog([]byte(`{"version":"t","packages":[{"ecosystem":"pypi","name":"requests","status":"clean"}]}`))
	s := NewScanner(writeFiles(t, map[string]string{"requirements.txt": "requests>=2\nacme-internal-billing>=1\n"}), cat)
	s.ResolveKnown = true
	r := s.Run()
	for _, p := range asked {
		if strings.Contains(p, "acme-internal") {
			t.Fatalf("a name the catalogue doesn't list was sent: %s", p)
		}
	}
	got := map[string]bool{}
	for _, p := range r.Packages {
		got[p.Name] = true
	}
	if !got["urllib3"] {
		t.Error("the known package's own dependencies should be filled in")
	}
	if c := r.Coverage.Ecosystems["pypi"]; c.NotLookedUp != 1 || c.Resolved != 0 {
		t.Errorf("want 1 not looked up and the tree not counted as resolved: %+v", c)
	}
}

func TestSwiftPMAndCocoaPodsWithoutLockfiles(t *testing.T) {
	refs := func(tags ...string) string {
		var b strings.Builder
		for _, tg := range tags {
			b.WriteString("003f0123456789abcdef0123456789abcdef01234567 refs/tags/" + tg + "\n")
		}
		return b.String()
	}
	bodies := map[string]string{
		"/github.com/apple/swift-log.git/info/refs":               refs("1.4.0", "1.5.3", "1.6.0-rc1", "2.0.0"),
		"/raw/apple/swift-log/1.5.3/Package.swift":                `let package = Package(name: "Logging", products: [.library(name: "Logging", targets: ["Logging"])], dependencies: [.package(url: "https://github.com/apple/swift-atomics.git", .upToNextMinor(from: "1.1.0"))], targets: [.target(name: "Logging")])`,
		"/github.com/apple/swift-atomics.git/info/refs":           refs("v1.1.0", "v1.1.4", "v1.2.0"),
		"/raw/apple/swift-atomics/v1.1.4/Package.swift":           `let package = Package(name: "Atomics")`,
		"/cdn/all_pods_versions_d_a_2.txt":                        "Alamofire/5.7.0/5.8.1/6.0.0-beta.1\n",
		"/cdn/Specs/d/a/2/Alamofire/5.8.1/Alamofire.podspec.json": `{"name":"Alamofire","version":"5.8.1"}`,
	}
	srv, _ := fakeRegistries(t, bodies, nil)
	savedGit, savedRaw, savedCDN := gitBase, swiftBase["github.com"], cocoaCDN
	gitBase, swiftBase["github.com"], cocoaCDN = srv.URL+"/", srv.URL+"/raw/", srv.URL+"/cdn/"
	defer func() { gitBase, swiftBase["github.com"], cocoaCDN = savedGit, savedRaw, savedCDN }()

	r, got := resolveDir(t, map[string]string{
		"Package.swift": `// swift-tools-version:5.9
import PackageDescription
let package = Package(
  name: "App",
  products: [.library(name: "App", targets: ["App"])],
  dependencies: [
    helper(url: "https://github.com/apple/swift-log", from: "1.4.0"),
    .package(path: "../Local"),
    .package(url: "https://github.com/gone/deleted-repo.git", from: "1.0.0"),
  ],
  targets: [.target(name: "App", dependencies: [.product(name: "Logging", package: "swift-log")])]
)
func helper(url: String, from version: Version) -> Package.Dependency { .package(url: url, from: version) }
`,
		"ios/Podfile": "platform :ios, '15.0'\ntarget 'App' do\n  pod 'Alamofire', '~> 5.7'\n  pod 'Mine', :path => '../Mine'\nend\n",
	})
	want := map[string]string{"swiftpm:github.com/apple/swift-log": "1.5.3", "swiftpm:github.com/apple/swift-atomics": "1.1.4",
		"cocoapods:Alamofire": "5.8.1"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: want %s, got %q", k, v, got[k])
		}
	}
	for _, eco := range []string{"swiftpm", "cocoapods"} {
		if c := r.Coverage.Ecosystems[eco]; c == nil || c.Resolved != 1 {
			t.Errorf("%s manifest should count as resolved: %+v", eco, c)
		}
	}

	// A manifest whose package URL the parser can't place is never called complete.
	r2, _ := resolveDir(t, map[string]string{"Package.swift": `let deps = ["https://github.com/apple/swift-log"].map { url: "https://github.com/apple/swift-log" }
let package = Package(name: "X", dependencies: deps)`})
	if c := r2.Coverage.Ecosystems["swiftpm"]; c == nil || c.Resolved != 0 {
		t.Errorf("unreadable dependencies must leave the tree unresolved: %+v", c)
	}
}
