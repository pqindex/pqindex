package main

import (
	"strings"
	"testing"
)

const mainGo = "package main\n\nfunc main() {}\n"

func goStd(t *testing.T, files map[string]string) *ReportPackage {
	t.Helper()
	p := find(scanDir(t, writeFiles(t, files)), "go", "go-stdlib")
	if p == nil {
		t.Fatal("no go-stdlib row")
	}
	return p
}

func hasSetting(p *ReportPackage, kind, file string) bool {
	for _, s := range p.Settings {
		if s.Kind == kind && s.File == file {
			return true
		}
	}
	return false
}

func TestStripGoKeepsLinesAndDropsCommentsAndStrings(t *testing.T) {
	src := "//go:debug tlsmlkem=1\n/*\n//go:debug tlsmlkem=0\nCurvePreferences: []tls.CurveID{tls.CurveP256},\n*/\ns := `\nTLS_RSA_WITH_AES\n`\nq := \"a \\\" /* x\" // c\npackage main\n"
	got := string(stripGo([]byte(src), true))
	if strings.Count(got, "\n") != strings.Count(src, "\n") {
		t.Fatalf("line count changed:\n%s", got)
	}
	for _, gone := range []string{"tlsmlkem=0", "CurvePreferences", "TLS_RSA_WITH", "/* x"} {
		if strings.Contains(got, gone) {
			t.Errorf("%q should be blanked:\n%s", gone, got)
		}
	}
	if !strings.Contains(got, "//go:debug tlsmlkem=1") || !strings.Contains(got, "// c") {
		t.Errorf("line comments should be kept:\n%s", got)
	}
	if strings.Contains(string(stripGo([]byte(src), false)), "go:debug") {
		t.Error("keepLine=false should blank line comments too")
	}
}

func TestGoLineDecidesNotToolchain(t *testing.T) {
	p := goStd(t, map[string]string{"go.mod": "module x\n\ngo 1.23\n\ntoolchain go1.24.3\n", "main.go": mainGo})
	if p.Status != "vulnerable" || p.Cause != "version" || !strings.Contains(p.Reason, "toolchain line") {
		t.Fatalf("go 1.23 + toolchain go1.24.3 keeps it off: %+v", p)
	}
	if !hasSetting(p, "off", "go.mod") || p.Settings[0].Line != 3 {
		t.Errorf("the go line should be cited at go.mod:3: %+v", p.Settings)
	}
	if p := goStd(t, map[string]string{"go.mod": "module x\n\ngo 1.24\n", "main.go": mainGo}); p.Status != "partial" || p.Cause != "" {
		t.Errorf("go 1.24 program: %+v", p)
	}
}

func TestGodebugOrderAndOverrides(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"godebug default old", map[string]string{"go.mod": "module x\ngo 1.25\ngodebug default=go1.23\n", "main.go": mainGo}, "vulnerable"},
		{"godebug block re-enable", map[string]string{"go.mod": "module x\ngo 1.22\ngodebug (\n\ttlsmlkem=1\n)\n", "main.go": mainGo}, "partial"},
		{"go:debug re-enable", map[string]string{"go.mod": "module x\ngo 1.25\ngodebug default=go1.23\n", "main.go": "//go:debug tlsmlkem=1\npackage main\n"}, "partial"},
		{"go:debug off", map[string]string{"go.mod": "module x\ngo 1.25\n", "cmd/a/main.go": "//go:debug tlsmlkem=0\npackage main\n"}, "vulnerable"},
		{"go:debug after package clause ignored", map[string]string{"go.mod": "module x\ngo 1.25\n", "main.go": "package main\n//go:debug tlsmlkem=0\n"}, "partial"},
		{"go:debug in a block comment ignored", map[string]string{"go.mod": "module x\ngo 1.25\n", "main.go": "/*\n//go:debug tlsmlkem=0\n*/\npackage main\n"}, "partial"},
		{"Dockerfile GODEBUG off", map[string]string{"go.mod": "module x\ngo 1.25\n", "main.go": mainGo, "Dockerfile": "FROM scratch\nENV GODEBUG=tlsmlkem=0,x509sha1=1\n"}, "vulnerable"},
		{"commented GODEBUG ignored", map[string]string{"go.mod": "module x\ngo 1.25\n", "main.go": mainGo, "deploy/app.yaml": "# GODEBUG: tlsmlkem=0\n"}, "partial"},
		{"CI workflow ignored", map[string]string{"go.mod": "module x\ngo 1.25\n", "main.go": mainGo, ".github/workflows/ci.yml": "env:\n  GODEBUG: tlsmlkem=0\n"}, "partial"},
		{"env re-enables one program", map[string]string{"go.mod": "module x\ngo 1.22\n", "main.go": mainGo, ".env": "GODEBUG=tlsmlkem=1\n"}, "partial"},
	}
	for _, c := range cases {
		if p := goStd(t, c.files); p.Status != c.want {
			t.Errorf("%s: got %s want %s (%s) %+v", c.name, p.Status, c.want, p.Reason, p.Settings)
		}
	}
	p := goStd(t, map[string]string{"go.mod": "module x\ngo 1.25\n", "main.go": mainGo, "Dockerfile": "FROM scratch\nENV GODEBUG=tlsmlkem=0\n"})
	if p.Cause != "setting" || !hasSetting(p, "off", "Dockerfile") || !strings.Contains(p.Reason, "Dockerfile:2") {
		t.Errorf("the Dockerfile line should be cited: %+v", p)
	}
}

func TestCurvePreferences(t *testing.T) {
	mod := "module x\ngo 1.25\n"
	cfg := func(body string) map[string]string {
		return map[string]string{"go.mod": mod, "main.go": mainGo, "server/tls.go": "package server\n\nimport \"crypto/tls\"\n\n" + body}
	}
	pinned := goStd(t, cfg("var c = &tls.Config{\n\tMinVersion: tls.VersionTLS12,\n\tCurvePreferences: []tls.CurveID{\n\t\ttls.CurveP256,\n\t\ttls.X25519,\n\t},\n}\n"))
	if pinned.Status != "vulnerable" || pinned.Cause != "setting" || !hasSetting(pinned, "off", "server/tls.go") {
		t.Fatalf("a classical curve list pins key exchange: %+v", pinned)
	}
	if pinned.Settings[0].Line != 7 {
		t.Errorf("cite the CurvePreferences line, got %d", pinned.Settings[0].Line)
	}
	for name, body := range map[string]string{
		"hybrid first":  "var c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}\n",
		"empty list":    "var c = &tls.Config{CurvePreferences: []tls.CurveID{}}\n",
		"commented out": "/*\nvar c = &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}}\n*/\n",
		"in a string":   "const doc = `CurvePreferences: []tls.CurveID{tls.CurveP256}`\n",
		"appended":      "func f(c *tls.Config) { c.CurvePreferences = append(c.CurvePreferences, tls.X25519MLKEM768) }\n",
		"comparison":    "func f(c *tls.Config) bool { return c.CurvePreferences == nil }\n",
	} {
		if p := goStd(t, cfg(body)); p.Status != "partial" || len(p.Settings) != 0 {
			t.Errorf("%s: should not count: %s %+v", name, p.Status, p.Settings)
		}
	}
	indirect := goStd(t, cfg("func f(curves []tls.CurveID) *tls.Config { return &tls.Config{CurvePreferences: curves} }\n"))
	if indirect.Status != "partial" || !hasSetting(indirect, "check", "server/tls.go") || !strings.Contains(indirect.Reason, "check by hand") {
		t.Errorf("a curve list from a variable is a check, not a verdict: %+v", indirect)
	}
	test := map[string]string{"go.mod": mod, "main.go": mainGo, "server/tls_test.go": "package server\nvar c = &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}}\n"}
	if p := goStd(t, test); p.Status != "partial" {
		t.Errorf("test files don't ship: %+v", p)
	}
}

func TestRSAKeyExchangeIsReportedNotDecisive(t *testing.T) {
	files := map[string]string{"go.mod": "module x\ngo 1.25\n", "main.go": mainGo,
		"tls.go":   "package main\n\nvar c = &tls.Config{\n\tGetCertificate: func() {},\n\tCipherSuites: []uint16{\n\t\ttls.TLS_RSA_WITH_AES_128_GCM_SHA256,\n\t},\n}\n",
		"names.go": "package main\n\nvar names = map[string]uint16{\"TLS_RSA_WITH_AES_128_CBC_SHA\": 0x2f}\n"}
	p := goStd(t, files)
	if p.Status != "partial" || !hasSetting(p, "rsa", "tls.go") || !hasSetting(p, "check", "names.go") || hasSetting(p, "check", "tls.go") {
		t.Fatalf("RSA suites: %+v", p)
	}
	if !strings.Contains(p.Reason, "TLS 1.2 RSA key exchange") {
		t.Errorf("reason should say RSA key exchange is on: %s", p.Reason)
	}
	env := goStd(t, map[string]string{"go.mod": "module x\ngo 1.25\n", "main.go": mainGo, "run.sh": "GODEBUG=tlsrsakex=1 ./app\n"})
	if env.Status != "partial" || !hasSetting(env, "rsa", "run.sh") {
		t.Errorf("tlsrsakex=1: %+v", env)
	}
}

func TestLibraryGoLineDoesNotDecide(t *testing.T) {
	lib := goStd(t, map[string]string{"go.mod": "module example.com/lib\ngo 1.22\n", "lib.go": "package lib\n", "examples/demo/main.go": mainGo})
	if lib.Status != "partial" || lib.Cause != "library" || !strings.Contains(lib.Reason, "program that imports it") {
		t.Fatalf("a library's go line doesn't set its importers' defaults (examples don't count as programs): %+v", lib)
	}
	newer := goStd(t, map[string]string{"go.mod": "module example.com/lib\ngo 1.24.2\n", "lib.go": "package lib\n"})
	if newer.Status != "partial" || !strings.Contains(newer.Reason, "requiring Go 1.24.2") {
		t.Errorf("library requiring 1.24+: %+v", newer)
	}
	pinned := goStd(t, map[string]string{"go.mod": "module example.com/lib\ngo 1.22\n", "lib.go": "package lib\nvar c = &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP384}}\n"})
	if pinned.Status != "vulnerable" || pinned.Cause != "setting" {
		t.Errorf("a curve pin in a library still pins whoever uses it: %+v", pinned)
	}
}

func TestEachProgramUsesItsOwnModule(t *testing.T) {
	files := map[string]string{
		"go.mod":            "module example.com/lib\ngo 1.25\n",
		"lib.go":            "package lib\n",
		"tools/gen/go.mod":  "module example.com/gen\ngo 1.21\n",
		"tools/gen/main.go": mainGo,
	}
	p := goStd(t, files)
	if p.Status != "vulnerable" || p.Cause != "version" || !hasSetting(p, "off", "tools/gen/go.mod") || p.Version != "1.21" {
		t.Fatalf("the program's module decides: %+v", p)
	}
	work := goStd(t, map[string]string{"go.work": "go 1.22\n\nuse ./svc\n", "svc/go.mod": "module svc\ngo 1.25\n", "svc/main.go": mainGo})
	if work.Status != "vulnerable" || !hasSetting(work, "off", "go.work") {
		t.Errorf("a workspace build uses go.work's go line: %+v", work)
	}
}

func TestAnOldGoLineUnderASettingIsCitedToo(t *testing.T) {
	p := goStd(t, map[string]string{"go.mod": "module x\n\ngo 1.23\n", "main.go": "//go:debug tlsmlkem=0\npackage main\n"})
	if p.Status != "vulnerable" || p.Cause != "setting" || !hasSetting(p, "off", "main.go") || !hasSetting(p, "off", "go.mod") {
		t.Fatalf("removing the go:debug line alone would leave go 1.23 classical, so both are cited: %+v", p.Settings)
	}
	if ok := goStd(t, map[string]string{"go.mod": "module x\n\ngo 1.25\n", "main.go": "//go:debug tlsmlkem=0\npackage main\n"}); hasSetting(ok, "off", "go.mod") {
		t.Errorf("a current go line is not cited: %+v", ok.Settings)
	}
}

func TestGoLineAboveVerifiedReleaseIsUnconfirmed(t *testing.T) {
	p := goStd(t, map[string]string{"go.mod": "module x\n\ngo 1.29\n", "main.go": mainGo})
	if p.Confirm != "unconfirmed" || !hasSetting(p, "check", "go.mod") {
		t.Fatalf("go 1.29 is beyond the verified releases: %+v", p)
	}
	if p.Settings[0].Rule != "7b9dbb4cdf" || p.Settings[0].Severity != "low" {
		t.Errorf("the check should carry its rule id: %+v", p.Settings[0])
	}
	if p := goStd(t, map[string]string{"go.mod": "module x\n\ngo 1.28.2\n", "main.go": mainGo}); p.Confirm != "" {
		t.Errorf("go 1.28.2 is verified: %+v", p)
	}
}

func TestRSAKexIgnoredFromGo127(t *testing.T) {
	old := goStd(t, map[string]string{"go.mod": "module x\n\ngo 1.26\n\ngodebug tlsrsakex=1\n", "main.go": mainGo})
	if !hasSetting(old, "rsa", "go.mod") {
		t.Fatalf("tlsrsakex=1 on go 1.26 brings RSA key exchange back: %+v", old.Settings)
	}
	newer := goStd(t, map[string]string{"go.mod": "module x\n\ngo 1.27\n\ngodebug tlsrsakex=1\n", "main.go": mainGo,
		"Dockerfile": "FROM scratch\nENV GODEBUG=tlsrsakex=1\n"})
	if hasSetting(newer, "rsa", "go.mod") || hasSetting(newer, "rsa", "Dockerfile") {
		t.Errorf("Go 1.27 removed tlsrsakex, so it does nothing: %+v", newer.Settings)
	}
}

func TestWorkspaceGovernsOnlyTheModulesItUses(t *testing.T) {
	files := map[string]string{
		"go.work":      "go 1.23\n\nuse ./app\n",
		"app/go.mod":   "module app\n\ngo 1.24\n",
		"app/main.go":  mainGo,
		"tool/go.mod":  "module tool\n\ngo 1.24\n",
		"tool/main.go": mainGo,
	}
	p := goStd(t, files)
	if !hasSetting(p, "off", "go.work") {
		t.Fatalf("app builds in the workspace, on go 1.23: %+v", p.Settings)
	}
	if hasSetting(p, "off", "tool/go.mod") {
		t.Errorf("tool is not in the workspace's use list: %+v", p.Settings)
	}
	files["go.work"] = "go 1.23\n\nuse ./app\n"
	delete(files, "app/main.go")
	if p := goStd(t, files); hasSetting(p, "off", "go.work") {
		t.Errorf("the workspace's only module has no program, and tool is outside it: %+v", p.Settings)
	}
}

func TestOnlyChecksLeaveItUnconfirmed(t *testing.T) {
	p := goStd(t, map[string]string{"go.mod": "module x\n\ngo 1.24\n", "main.go": mainGo,
		"tls.go": "package main\n\nvar cfg = &tls.Config{CurvePreferences: curves()}\n"})
	if p.Status == "vulnerable" || p.Confirm != "unconfirmed" {
		t.Fatalf("a curve list the scan can't read is neither exposure nor clean: %+v", p)
	}
	if !hasSetting(p, "check", "tls.go") || p.Settings[0].Rule != "167d98676c" {
		t.Errorf("the curve list should be cited with its rule: %+v", p.Settings)
	}
}

// A tlsmlkem key beats default= wherever each is set, as cmd/go merges them.
func TestKeyBeatsDefaultAcrossLevels(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"module key, program default", map[string]string{"go.mod": "module x\ngo 1.25\ngodebug tlsmlkem=1\n", "main.go": "//go:debug default=go1.21\npackage main\n"}, "partial"},
		{"module key off, program default new", map[string]string{"go.mod": "module x\ngo 1.25\ngodebug tlsmlkem=0\n", "main.go": "//go:debug default=go1.25\npackage main\n"}, "vulnerable"},
		{"program default over module default", map[string]string{"go.mod": "module x\ngo 1.25\ngodebug default=go1.21\n", "main.go": "//go:debug default=go1.25\npackage main\n"}, "partial"},
		{"program key over module key", map[string]string{"go.mod": "module x\ngo 1.25\ngodebug tlsmlkem=1\n", "main.go": "//go:debug tlsmlkem=0\npackage main\n"}, "vulnerable"},
	}
	for _, c := range cases {
		if p := goStd(t, c.files); p.Status != c.want {
			t.Errorf("%s: got %s want %s (%s)", c.name, p.Status, c.want, p.Reason)
		}
	}
}

// Files the toolchain never builds, and directives it never reads, set nothing.
func TestDirectivesTheToolchainSkips(t *testing.T) {
	ignored := goStd(t, map[string]string{"go.mod": "module x\ngo 1.25\n", "main.go": mainGo,
		"gen.go": "//go:build ignore\n\n//go:debug tlsmlkem=0\npackage main\n"})
	if ignored.Status != "partial" {
		t.Errorf("a //go:build ignore file was read: %s %+v", ignored.Status, ignored.Settings)
	}
	glued := goStd(t, map[string]string{"go.mod": "module x\ngo 1.25\n", "main.go": "//go:debugtlsmlkem=0\npackage main\n"})
	if glued.Status != "partial" {
		t.Errorf("//go:debug without a space was read: %s", glued.Status)
	}
}

// Two //go:debug values under different build constraints are two builds: one off is enough.
func TestConflictingDirectivesAreSeparateBuilds(t *testing.T) {
	p := goStd(t, map[string]string{"go.mod": "module x\ngo 1.25\n",
		"main_linux.go":   "//go:build linux\n\n//go:debug tlsmlkem=0\npackage main\n\nfunc main() {}\n",
		"main_windows.go": "//go:build windows\n\n//go:debug tlsmlkem=1\npackage main\n\nfunc main() {}\n"})
	if p.Status != "vulnerable" || !hasSetting(p, "off", "main_linux.go") {
		t.Errorf("the linux build turns it off: %s %+v", p.Status, p.Settings)
	}
}

// GODEBUG written by the program and suites from tls.InsecureCipherSuites() are for a person to check.
func TestRuntimeGodebugAndInsecureSuitesAreChecked(t *testing.T) {
	cases := []struct {
		name, src string
		check     bool
	}{
		{"setenv tls literal", `os.Setenv("GODEBUG", "tlsmlkem=0")`, true},
		{"setenv variable", `os.Setenv("GODEBUG", cfg.Godebug)`, true},
		{"setenv other literal", `os.Setenv("GODEBUG", "http2client=0")`, false},
		{"setenv in a comment", `// os.Setenv("GODEBUG", v)`, false},
		{"insecure suites", `_ = tls.InsecureCipherSuites()`, true},
		{"insecure suites in a string", `_ = "tls.InsecureCipherSuites()"`, false},
	}
	for _, c := range cases {
		p := goStd(t, map[string]string{"go.mod": "module x\ngo 1.25\n",
			"main.go": "package main\n\nimport (\n\t\"crypto/tls\"\n\t\"os\"\n)\n\nfunc main() {\n\t" + c.src + "\n}\n"})
		if got := hasSetting(p, "check", "main.go"); got != c.check {
			t.Errorf("%s: check=%v want %v %+v", c.name, got, c.check, p.Settings)
		}
		if c.check && p.Confirm != "unconfirmed" {
			t.Errorf("%s: a setting to check leaves it unconfirmed, got %q", c.name, p.Confirm)
		}
	}
}

// GODEBUG is read from every file a program's environment is commonly set in, and a large file is still read.
func TestGodebugInMoreEnvironmentFiles(t *testing.T) {
	for _, f := range []string{"Makefile", "deploy/app.service", "Procfile", ".envrc", "infra/main.tf",
		"chart/templates/deploy.tpl", "config/app.toml", "config/app.json", "Containerfile"} {
		p := goStd(t, map[string]string{"go.mod": "module x\ngo 1.25\n", "main.go": mainGo, f: "GODEBUG=tlsmlkem=0\n"})
		if p.Status != "vulnerable" || !hasSetting(p, "off", f) {
			t.Errorf("%s: %s %+v", f, p.Status, p.Settings)
		}
	}
	big := strings.Repeat(`{"name": "pkg", "version": "1.0.0", "resolved": "https://registry.npmjs.org/pkg"},`+"\n", 40000)
	p := goStd(t, map[string]string{"go.mod": "module x\ngo 1.25\n", "main.go": mainGo, "package-lock.json": big})
	if p.Confirm != "" {
		t.Errorf("a large lockfile should be read, not left unread: %q %s", p.Confirm, p.Reason)
	}
}
