package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Runtime TLS pins: the lessons of the Go check (gotls.go) carried to the other platforms. A runtime's version
// decides its default key exchange (runtimes.go), but a configured group or curve list overrides the default on
// every version: a list without an ML-KEM group keeps key exchange classical. A list set from a value the scan
// can't read is a setting to check by hand, and a file the check could not read leaves a clean result unproven.
//
// What is read, by platform:
//   - node: ecdhCurve in TLS options and tls.DEFAULT_ECDH_CURVE, as string literals in product JS/TS;
//   - java-jdk: jdk.tls.namedGroups (System.setProperty, -D flags, properties and java.security files) and
//     SSLParameters.setNamedGroups;
//   - openssl (the base image's OpenSSL, which Python, Ruby, PHP, C, nginx, Apache and HAProxy use): Groups and
//     Curves in an OpenSSL config, nginx ssl_ecdh_curve, Apache SSLOpenSSLConfCmd Curves/Groups, HAProxy
//     ssl-default-bind-curves / ssl-default-server-curves, and Python's ssl set_ecdh_curve (a check: it names one
//     curve, and whether that excludes the hybrid group depends on the Python and OpenSSL build).
//
// Lines that are comments are skipped. Tests, fixtures, examples and CI folders are not what ships.

type runtimePin struct {
	platform string // node | java-jdk | openssl
	at       TLSSetting
}

type pinRule struct {
	re       *regexp.Regexp
	platform string
	what     string // what the setting is, for the citation
	ref      string
	// value picks the group list from the match; "" means the list is not a literal: a check.
	value func(m []string) string
}

const pinRuleOff, pinRuleCheck = "pqindex:groups-pinned", "pqindex:groups-indirect"

var (
	refNodeTLS  = "https://nodejs.org/api/tls.html#tlscreatesecurecontextoptions"
	refJSSE     = "https://docs.oracle.com/en/java/javase/21/security/java-secure-socket-extension-jsse-reference-guide.html"
	refOpenSSL  = "https://docs.openssl.org/3.5/man3/SSL_CONF_cmd/"
	refNginx    = "https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_ecdh_curve"
	refApache   = "https://httpd.apache.org/docs/2.4/mod/mod_ssl.html#sslopensslconfcmd"
	refHAProxy  = "https://docs.haproxy.org/2.9/configuration.html#3.1-ssl-default-bind-curves"
	refPythonSS = "https://docs.python.org/3/library/ssl.html#ssl.SSLContext.set_ecdh_curve"
	second      = func(m []string) string { return m[2] }
	literalOnly = func(m []string) string { return "" }
)

var pinRules = map[string][]pinRule{ // by file kind: code extension, or "config"
	"js": {
		{re: regexp.MustCompile(`\becdhCurve\s*:\s*(['"` + "`" + `])([^'"` + "`" + `]*)['"` + "`" + `]`), platform: "node", what: "ecdhCurve", ref: refNodeTLS, value: second},
		{re: regexp.MustCompile(`\btls\.DEFAULT_ECDH_CURVE\s*=\s*(['"` + "`" + `])([^'"` + "`" + `]*)['"` + "`" + `]`), platform: "node", what: "tls.DEFAULT_ECDH_CURVE", ref: refNodeTLS, value: second},
		{re: regexp.MustCompile(`\becdhCurve\s*:\s*([A-Za-z_$][\w$.]*)`), platform: "node", what: "ecdhCurve", ref: refNodeTLS, value: literalOnly},
	},
	"jvm": {
		{re: regexp.MustCompile(`setProperty\(\s*"jdk\.tls\.namedGroups"\s*,\s*(")([^"]*)"`), platform: "java-jdk", what: "jdk.tls.namedGroups", ref: refJSSE, value: second},
		{re: regexp.MustCompile(`setNamedGroups\(\s*new\s+String\s*\[\s*\]\s*\{()([^}]*)\}`), platform: "java-jdk", what: "SSLParameters.setNamedGroups", ref: refJSSE, value: second},
		{re: regexp.MustCompile(`setNamedGroups\(\s*([A-Za-z_][\w.]*)\s*\)`), platform: "java-jdk", what: "SSLParameters.setNamedGroups", ref: refJSSE, value: literalOnly},
	},
	"py": {
		{re: regexp.MustCompile(`\.set_ecdh_curve\(\s*(['"])([^'"]*)['"]`), platform: "openssl", what: "Python ssl set_ecdh_curve", ref: refPythonSS, value: literalOnly},
	},
	// An OpenSSL config (openssl.cnf, or a .conf named for OpenSSL): its Groups or Curves line. Read only there:
	// "Groups =" in any other config file is something else.
	"cnf": {
		{re: regexp.MustCompile(`^\s*(Groups|Curves)\s*=\s*(\S.*)$`), platform: "openssl", what: "OpenSSL config Groups/Curves", ref: refOpenSSL, value: second},
	},
	"config": {
		{re: regexp.MustCompile(`-Djdk\.tls\.namedGroups=("?)([^"\s]+)`), platform: "java-jdk", what: "-Djdk.tls.namedGroups", ref: refJSSE, value: second},
		{re: regexp.MustCompile(`^\s*(jdk\.tls\.namedGroups)\s*=\s*(\S.*)$`), platform: "java-jdk", what: "jdk.tls.namedGroups", ref: refJSSE, value: second},
		{re: regexp.MustCompile(`\b(ssl_ecdh_curve)\s+([^;]+);`), platform: "openssl", what: "nginx ssl_ecdh_curve", ref: refNginx, value: second},
		{re: regexp.MustCompile(`(?i)\bSSLOpenSSLConfCmd\s+(Curves|Groups)\s+(\S+)`), platform: "openssl", what: "Apache SSLOpenSSLConfCmd", ref: refApache, value: second},
		{re: regexp.MustCompile(`\b(ssl-default-(?:bind|server)-curves)\s+(\S+)`), platform: "openssl", what: "HAProxy curves", ref: refHAProxy, value: second},
	},
}

// pinKind names the rule set a file is read with, or "" when it is not read.
func pinKind(name string) string {
	n := strings.ToLower(name)
	switch ext := filepath.Ext(n); {
	case ext == ".js" || ext == ".mjs" || ext == ".cjs" || ext == ".ts" || ext == ".tsx" || ext == ".jsx":
		return "js"
	case ext == ".java" || ext == ".kt" || ext == ".scala" || ext == ".groovy":
		return "jvm"
	case ext == ".py":
		return "py"
	case ext == ".cnf" || (ext == ".conf" && strings.Contains(n, "openssl")):
		return "cnf"
	case ext == ".conf" || ext == ".properties" || ext == ".security" || ext == ".yaml" || ext == ".yml" ||
		ext == ".sh" || ext == ".env" || ext == ".cfg" || ext == ".gradle" || ext == ".kts" || ext == ".xml" ||
		n == ".env" || strings.HasPrefix(n, ".env.") || isDockerfile(name) || strings.HasSuffix(n, ".conf.template"):
		return "config"
	}
	return ""
}

// hasMLKEM: a group list that names a post-quantum hybrid (X25519MLKEM768 and its kin), in any platform's spelling.
func hasMLKEM(list string) bool {
	l := strings.ToLower(list)
	return strings.Contains(l, "mlkem") || strings.Contains(l, "ml-kem") || strings.Contains(l, "ml_kem")
}

// collectRuntimePins reads every product file a pin can sit in.
func (s *Scanner) collectRuntimePins() {
	filepath.WalkDir(s.Root, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if e.IsDir() {
			if p != s.Root && (skipDirs[e.Name()] || strings.HasPrefix(e.Name(), ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		kind := pinKind(e.Name())
		rel := s.rel(p)
		if kind == "" || nonProductPath(rel) || hiddenPath(rel) {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil || len(b) > configMaxBytes {
			s.pinsUnread = append(s.pinsUnread, rel)
			return nil
		}
		low := strings.ToLower(string(b))
		if !strings.Contains(low, "ecdh") && !strings.Contains(low, "groups") && !strings.Contains(low, "curves") {
			return nil
		}
		for i, line := range strings.Split(string(b), "\n") {
			if commentLine(strings.TrimSpace(line)) {
				continue
			}
			for _, r := range pinRules[kind] {
				m := r.re.FindStringSubmatch(line)
				if m == nil {
					continue
				}
				at := TLSSetting{File: rel, Line: i + 1, Match: trimMatch(line), Ref: r.ref}
				switch list := strings.Trim(strings.TrimSpace(r.value(m)), `"'`); {
				case r.value(m) == "" && len(m) > 2 && m[2] != "" && r.platform == "openssl":
					at.Kind, at.What = "check", r.what+" "+m[2]+": pins one curve; check it keeps X25519MLKEM768 on this Python and OpenSSL"
				case r.value(m) == "":
					at.Kind, at.What = "check", r.what+" set from a value the scan can't read; check it includes X25519MLKEM768"
				case strings.EqualFold(list, "auto") || hasMLKEM(list):
					continue // the defaults, or a list that keeps the hybrid group
				default:
					at.Kind, at.What = "off", r.what+" "+list+" has no ML-KEM group"
				}
				if at.Kind == "off" {
					at.Rule, at.Severity = pinRuleOff, "high"
				} else {
					at.Rule, at.Severity = pinRuleCheck, "low"
				}
				s.pins = append(s.pins, runtimePin{platform: r.platform, at: at})
				break // one rule per line
			}
		}
		return nil
	})
}

// applyPins puts a platform's pins on its runtime row: one without an ML-KEM group decides the status whatever the
// version; settings to check, or files that went unread, leave an otherwise clean row unproven.
func (s *Scanner) applyPins(rp *ReportPackage) {
	var off, check []TLSSetting
	for _, p := range s.pins {
		if p.platform != rp.Name {
			continue
		}
		if p.at.Kind == "off" {
			off = append(off, p.at)
		} else {
			check = append(check, p.at)
		}
	}
	rp.Settings = append(append([]TLSSetting{}, off...), check...)
	switch {
	case len(off) > 0:
		more := ""
		if len(off) > 1 {
			more = " (+" + itoa(len(off)-1) + " more)"
		}
		rp.Status, rp.Cause = "vulnerable", "setting"
		rp.reason = off[0].What + " (" + off[0].File + ":" + itoa(off[0].Line) + "): TLS key exchange stays classical whatever the version" + more
	case rp.Status == "vulnerable":
	case len(s.pinsUnread) > 0:
		rp.Confirm = "unchecked"
		rp.ConfirmReason = itoa(len(s.pinsUnread)) + " file" + plural(len(s.pinsUnread)) + " that can set TLS groups could not be read (" + s.pinsUnread[0] + ")"
	case len(check) > 0:
		rp.Confirm = "unconfirmed"
		rp.ConfirmReason = itoa(len(check)) + " TLS group setting" + plural(len(check)) + " to check by hand"
	}
	if len(check) > 0 && len(off) > 0 {
		rp.reason += "; " + itoa(len(check)) + " setting" + plural(len(check)) + " to check by hand"
	}
}
