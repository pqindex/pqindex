package main

import (
	"strings"
	"testing"
)

func pinRow(t *testing.T, files map[string]string, platform string) *ReportPackage {
	t.Helper()
	return find(scanDir(t, writeFiles(t, files)), "system", platform)
}

func TestNodeEcdhCurveWithoutMLKEMIsOff(t *testing.T) {
	files := map[string]string{".nvmrc": "24.5.0\n", "server.js": "const s = tls.createServer({ ecdhCurve: 'P-256:X25519' })\n"}
	p := pinRow(t, files, "node")
	if p == nil || p.Status != "vulnerable" || p.Cause != "setting" || !hasSetting(p, "off", "server.js") {
		t.Fatalf("a pinned curve list without ML-KEM keeps Node classical on any version: %+v", p)
	}
	if p.Settings[0].Rule != pinRuleOff || p.Settings[0].Line != 1 {
		t.Errorf("the pin should be cited with its rule at server.js:1: %+v", p.Settings[0])
	}
	files["server.js"] = "const s = tls.createServer({ ecdhCurve: 'X25519MLKEM768:X25519' })\n"
	if p := pinRow(t, files, "node"); p != nil && (p.Status == "vulnerable" || p.Cause != "") {
		t.Errorf("a list that keeps the hybrid group is fine: %+v", p)
	}
	files["server.js"] = "const s = tls.createServer({ ecdhCurve: curves })\n"
	if p := pinRow(t, files, "node"); p == nil || p.Confirm != "unconfirmed" || !hasSetting(p, "check", "server.js") {
		t.Errorf("a list from a variable is a check: %+v", p)
	}
	files["server.js"] = "// tls.createServer({ ecdhCurve: 'P-256' })\n"
	files["server.test.js"] = "tls.createServer({ ecdhCurve: 'P-256' })\n"
	if p := pinRow(t, files, "node"); p != nil && len(p.Settings) > 0 {
		t.Errorf("comments and tests are not configuration: %+v", p.Settings)
	}
}

func TestJavaNamedGroupsFromTheEnvironment(t *testing.T) {
	p := pinRow(t, map[string]string{"Dockerfile": "FROM eclipse-temurin:27-jre\nENV JAVA_TOOL_OPTIONS=\"-Djdk.tls.namedGroups=x25519,secp256r1\"\n"}, "java-jdk")
	if p == nil || p.Status != "vulnerable" || !hasSetting(p, "off", "Dockerfile") {
		t.Fatalf("jdk.tls.namedGroups without ML-KEM keeps the JDK classical: %+v", p)
	}
}

func TestOpenSSLGroupsAndServerCurves(t *testing.T) {
	p := pinRow(t, map[string]string{"nginx.conf": "server {\n  ssl_ecdh_curve X25519:prime256v1;\n}\n"}, "openssl")
	if p == nil || p.Status != "vulnerable" || !hasSetting(p, "off", "nginx.conf") || p.Settings[0].Line != 2 {
		t.Fatalf("nginx ssl_ecdh_curve without ML-KEM: %+v", p)
	}
	ok := pinRow(t, map[string]string{"openssl.cnf": "[system_default_sect]\nGroups = X25519MLKEM768:X25519\n"}, "openssl")
	if ok != nil && ok.Status == "vulnerable" {
		t.Errorf("an OpenSSL config that keeps the hybrid group is fine: %+v", ok)
	}
	if p := pinRow(t, map[string]string{"app.cfg": "Groups = admins\n"}, "openssl"); p != nil && len(p.Settings) > 0 {
		t.Errorf("Groups in a config that isn't OpenSSL's is something else: %+v", p.Settings)
	}
	py := pinRow(t, map[string]string{"client.py": "ctx.set_ecdh_curve('prime256v1')\n"}, "openssl")
	if py == nil || py.Status == "vulnerable" || !hasSetting(py, "check", "client.py") || !strings.Contains(py.Settings[0].What, "prime256v1") {
		t.Errorf("Python set_ecdh_curve is a check: %+v", py)
	}
}
