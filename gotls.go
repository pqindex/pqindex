package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Go's TLS key exchange: hybrid post-quantum (X25519MLKEM768) by default from Go 1.24, unless the repo turns it off.
// Settings are bound to the program they apply to where the repo shows it:
//
//   - GODEBUG defaults come from the go line of the module that builds the program (its main package), never from the
//     toolchain line, and never from a library's go line: a program importing a library sets its own defaults.
//   - Later sources override earlier ones: go line, godebug default=, godebug tlsmlkem= (go.mod, or go.work for a
//     workspace build), then //go:debug in the program's main package, then GODEBUG in the environment.
//   - A CurvePreferences list without an ML-KEM group keeps key exchange classical on every Go version.
//   - TLS 1.2 RSA key exchange (TLS_RSA_WITH_* in a tls.Config, tlsrsakex=1) is reported but does not decide the
//     status: TLS 1.3 peers still get ML-KEM.
//   - What can't be judged from the repo (a curve list from a variable, RSA suite names as text, a GODEBUG re-enable
//     that can't be tied to one program) is a "check" setting: a person has to look.
//
// Comments and string literals are blanked before code is read (stripGo), so an example in a comment is not a setting.

// TLSSetting is one cited Go TLS setting on the go-stdlib row.
type TLSSetting struct {
	File  string `json:"file"`
	Line  int    `json:"line"`
	Kind  string `json:"kind"` // off: keeps key exchange classical | rsa: TLS 1.2 RSA key exchange | check: judge by hand
	What  string `json:"what"`
	Match string `json:"match,omitempty"`
	// The matching rule, its severity and a reference (gotls_rules.go).
	Rule     string `json:"rule,omitempty"`
	Severity string `json:"severity,omitempty"`
	Ref      string `json:"ref,omitempty"`
}

type goModuleInfo struct {
	dir string // absolute
	rel string // the go.mod or go.work, relative to the root
	gm  *goMod
}

type goDebugHit struct {
	dir        string // the main package's directory (absolute)
	key, value string
	at         TLSSetting
}

type goTLSState struct {
	mains  map[string]string // main package directory (absolute) → one of its files (relative)
	debugs []goDebugHit      // //go:debug lines in main packages
	code   []TLSSetting      // curve lists and RSA suites in product Go code
	envOn  []TLSSetting      // GODEBUG tlsmlkem=1 outside Go code
	envOff []TLSSetting      // GODEBUG tlsmlkem=0 outside Go code
	envRSA []TLSSetting      // GODEBUG tlsrsakex=1 outside Go code
	unread []string          // Go or GODEBUG files that could not be read: the verdict cannot be clean without them

	verdict *goTLSVerdict
}

type goTLSVerdict struct {
	versions []string // the go lines that decide (programs; a library's own when it has none)
	manifest string
	status   string // "" keeps the catalogue's status for the versions
	confirm  string // "" | unconfirmed (a person has to look) | unchecked (files the check needs were not read)
	cause    string // version | setting | library
	reason   string
	settings []TLSSetting
}

// stripGo blanks Go comments and string, rune and raw-string literals, keeping every newline (and so every line
// number). keepLine keeps // comments, for //go:debug directives. Bytes, not runes: delimiters are ASCII.
func stripGo(src []byte, keepLine bool) []byte {
	out := make([]byte, len(src))
	blank := func(i int) {
		if src[i] == '\n' {
			out[i] = '\n'
		} else {
			out[i] = ' '
		}
	}
	for i := 0; i < len(src); {
		c, next := src[i], byte(0)
		if i+1 < len(src) {
			next = src[i+1]
		}
		switch {
		case c == '/' && next == '/':
			for ; i < len(src) && src[i] != '\n'; i++ {
				if keepLine {
					out[i] = src[i]
				} else {
					out[i] = ' '
				}
			}
		case c == '/' && next == '*':
			out[i], out[i+1] = ' ', ' '
			for i += 2; i < len(src) && !(src[i] == '*' && i+1 < len(src) && src[i+1] == '/'); i++ {
				blank(i)
			}
			for k := 0; k < 2 && i < len(src); k++ {
				out[i] = ' '
				i++
			}
		case c == '"' || c == '\'':
			out[i] = ' '
			for i++; i < len(src) && src[i] != c && src[i] != '\n'; i++ {
				if src[i] == '\\' && i+1 < len(src) && src[i+1] != '\n' {
					out[i] = ' '
					i++
				}
				out[i] = ' '
			}
			if i < len(src) && src[i] == c {
				out[i] = ' '
				i++
			}
		case c == '`':
			out[i] = ' '
			for i++; i < len(src) && src[i] != '`'; i++ {
				blank(i)
			}
			if i < len(src) {
				out[i] = ' '
				i++
			}
		default:
			out[i] = c
			i++
		}
	}
	return out
}

var (
	goPackageClause = regexp.MustCompile(`(?m)^[ \t]*package[ \t]+([A-Za-z_][A-Za-z0-9_]*)`)
	goCurveLiteral  = regexp.MustCompile(`\bCurvePreferences[ \t]*(?::|=)[ \t]*\[\]tls\.CurveID[ \t]*\{([^}]*)\}`)
	goCurveAny      = regexp.MustCompile(`\bCurvePreferences[ \t]*(?::|=)[ \t]*([^\n]*)`)
	goTLSConfigHead = regexp.MustCompile(`\btls\.Config[ \t]*\{`)
	goCipherSuites  = regexp.MustCompile(`\bCipherSuites[ \t]*(?::|=)[ \t]*\[\]uint16[ \t]*\{([^}]*)\}`)
	goEnvMLKEM      = regexp.MustCompile(`\btlsmlkem[ \t]*=[ \t]*([01])\b`)
	goEnvRSAKex     = regexp.MustCompile(`\btlsrsakex[ \t]*=[ \t]*1\b`)
)

func lineAt(b []byte, off int) int { return bytes.Count(b[:off], []byte("\n")) + 1 }

func lineText(b []byte, line int) string {
	ls := bytes.Split(b, []byte("\n"))
	if line-1 < len(ls) {
		return trimMatch(strings.TrimSuffix(string(ls[line-1]), "\r"))
	}
	return ""
}

// goTLSFile reads one non-test Go file of product code: its package clause, //go:debug lines, curve lists and RSA
// cipher suites.
func (s *Scanner) goTLSFile(abs, rel string, b []byte) {
	t := &s.goTLS
	if t.mains == nil {
		t.mains = map[string]string{}
	}
	low := asciiLower(b)
	debug := bytes.Contains(low, []byte("go:debug"))
	curves := bytes.Contains(low, []byte("curvepreferences"))
	rsa := bytes.Contains(low, []byte("tls_rsa_with_"))
	if !bytes.Contains(low, []byte("package main")) && !curves && !rsa {
		return
	}
	withLine := stripGo(b, true)
	pkg := goPackageClause.FindSubmatchIndex(withLine)
	if pkg != nil && string(withLine[pkg[2]:pkg[3]]) == "main" {
		dir := filepath.Dir(abs)
		if _, ok := t.mains[dir]; !ok {
			t.mains[dir] = rel
		}
		// Go reads //go:debug only before the package clause, and only in a main package.
		if debug {
			for i, l := range strings.Split(string(withLine[:pkg[0]]), "\n") {
				rest, ok := strings.CutPrefix(strings.TrimSpace(l), "//go:debug")
				if !ok {
					continue
				}
				for _, kv := range strings.FieldsFunc(rest, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
					if k, v, ok := strings.Cut(kv, "="); ok {
						at := TLSSetting{File: rel, Line: i + 1, What: "//go:debug " + kv, Match: trimMatch(l)}
						t.debugs = append(t.debugs, goDebugHit{dir: dir, key: k, value: v, at: at})
					}
				}
			}
		}
	}
	if !curves && !rsa {
		return
	}
	code := stripGo(b, false)
	cited := map[int]bool{}
	add := func(off int, kind, what string) {
		n := lineAt(code, off)
		cited[n] = true
		t.code = append(t.code, TLSSetting{File: rel, Line: n, Kind: kind, What: what, Match: lineText(b, n)})
	}
	// span marks every line of a cited list, so its suite names are not asked about again.
	span := func(from, to int) {
		for n := lineAt(code, from); n <= lineAt(code, to); n++ {
			cited[n] = true
		}
	}
	if curves {
		literal := map[int]bool{}
		for _, m := range goCurveLiteral.FindAllSubmatchIndex(code, -1) {
			literal[m[0]] = true
			body := string(code[m[2]:m[3]])
			if strings.TrimSpace(body) != "" && !strings.Contains(body, "MLKEM") { // an empty list means Go's defaults
				add(m[0], "off", "CurvePreferences without an ML-KEM group")
			}
		}
		for _, m := range goCurveAny.FindAllSubmatchIndex(code, -1) {
			rest := strings.TrimSpace(string(code[m[2]:m[3]]))
			if literal[m[0]] || rest == "" || strings.HasPrefix(rest, "=") || strings.HasPrefix(rest, "nil") ||
				strings.HasPrefix(rest, "[]tls.CurveID") || strings.Contains(rest, "MLKEM") {
				continue
			}
			add(m[0], "check", "CurvePreferences set from a value the scan can't read; check it includes tls.X25519MLKEM768")
		}
	}
	if rsa {
		for _, h := range goTLSConfigHead.FindAllIndex(code, -1) {
			end, depth := h[1], 1
			for ; end < len(code) && depth > 0; end++ {
				switch code[end] {
				case '{':
					depth++
				case '}':
					depth--
				}
			}
			for _, m := range goCipherSuites.FindAllSubmatchIndex(code[h[0]:end], -1) {
				if bytes.Contains(code[h[0]+m[2]:h[0]+m[3]], []byte("TLS_RSA_WITH_")) {
					add(h[0]+m[0], "rsa", "TLS_RSA_WITH_* in a tls.Config CipherSuites list")
					span(h[0]+m[0], h[0]+m[1])
				}
			}
		}
		for _, m := range regexp.MustCompile(`\.CipherSuites[ \t]*=[ \t]*\[\]uint16[ \t]*\{([^}]*)\}`).FindAllSubmatchIndex(code, -1) {
			if bytes.Contains(code[m[2]:m[3]], []byte("TLS_RSA_WITH_")) && !cited[lineAt(code, m[0])] {
				add(m[0], "rsa", "TLS_RSA_WITH_* assigned to CipherSuites")
				span(m[0], m[1])
			}
		}
		// Names elsewhere (a constant, a lookup table, a flag value): strings count here, comment lines don't.
		for i, l := range strings.Split(string(b), "\n") {
			if strings.Contains(l, "TLS_RSA_WITH_") && !cited[i+1] && !commentLine(strings.TrimSpace(l)) {
				t.code = append(t.code, TLSSetting{File: rel, Line: i + 1, Kind: "check", What: "RSA cipher suite names in Go code; check whether they reach a TLS configuration", Match: trimMatch(l)})
				break // one per file is enough to send a person there
			}
		}
	}
}

// goTLSEnvFile reads GODEBUG settings in a Dockerfile, manifest, script or .env file.
func (s *Scanner) goTLSEnvFile(abs string) {
	b, err := os.ReadFile(abs)
	rel := s.rel(abs)
	t := &s.goTLS
	if err != nil || len(b) > configMaxBytes {
		t.unread = append(t.unread, rel)
		return
	}
	if !bytes.Contains(b, []byte("tls")) {
		return
	}
	for i, l := range strings.Split(string(b), "\n") {
		trim := strings.TrimSpace(l)
		if strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, "//") {
			continue
		}
		at := TLSSetting{File: rel, Line: i + 1, Match: trimMatch(l)}
		if m := goEnvMLKEM.FindStringSubmatch(l); m != nil {
			at.What = "GODEBUG tlsmlkem=" + m[1]
			if m[1] == "0" {
				at.Kind = "off"
				t.envOff = append(t.envOff, at)
			} else {
				t.envOn = append(t.envOn, at)
			}
		}
		if goEnvRSAKex.MatchString(l) {
			at.What, at.Kind = "GODEBUG tlsrsakex=1", "rsa"
			t.envRSA = append(t.envRSA, at)
		}
	}
}

// goEnvFile: files where GODEBUG can be set for a running program.
func goEnvFile(name string) bool {
	n := strings.ToLower(name)
	ext := filepath.Ext(n)
	return isDockerfile(name) || ext == ".yaml" || ext == ".yml" || ext == ".sh" || ext == ".bash" || ext == ".env" ||
		n == ".env" || strings.HasPrefix(n, ".env.")
}

// hiddenPath: under a hidden folder (.github, .devcontainer, …): CI and editor settings, not what ships.
func hiddenPath(rel string) bool {
	parts := strings.Split(filepath.ToSlash(rel), "/")
	for _, p := range parts[:len(parts)-1] {
		if strings.HasPrefix(p, ".") && p != "." && p != ".." {
			return true
		}
	}
	return false
}
