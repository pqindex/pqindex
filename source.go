package main

import (
	"bytes"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"runtime"
	"sort"
	"strings"
	"sync"
)

// Evidence is one source line that shows quantum-vulnerable (or post-quantum) crypto use.
type Evidence struct {
	File      string `json:"file"`
	Line      int    `json:"line"`
	Algorithm string `json:"algorithm"`
	Match     string `json:"match"`
}

type srcPattern struct {
	exts string // space-separated extensions, "" = every code extension
	re   *regexp.Regexp
	algo string                    // fixed label, or
	fn   func(m []string) []string // labels derived from the submatches
	pq   bool
	prod bool // counts only in product code: tests and examples are full of sample keys
	info bool // a note (symmetric ciphers): reported, never part of the status
}

var codeExts = map[string]bool{".js": true, ".mjs": true, ".cjs": true, ".ts": true, ".tsx": true, ".py": true,
	".go": true, ".java": true, ".kt": true, ".rs": true, ".rb": true, ".php": true, ".cs": true,
	".c": true, ".cc": true, ".cpp": true, ".cxx": true, ".h": true, ".hh": true, ".hpp": true,
	".swift": true, ".m": true, ".mm": true, ".scala": true, ".dart": true, ".sh": true, ".bash": true,
	".groovy": true, ".vb": true, ".fs": true, ".fsx": true, ".ps1": true, ".psm1": true,
	".ex": true, ".exs": true, ".erl": true, ".hrl": true, ".lua": true, ".pl": true, ".pm": true, ".r": true, ".sol": true}

const (
	jsExts   = ".js .mjs .cjs .ts .tsx"
	javaExts = ".java .kt .scala .groovy"
	// .NET class names read the same in C#, VB.NET, F# and PowerShell
	dotnetExts = ".cs .vb .fs .fsx .ps1 .psm1"
	cExts      = ".c .cc .cpp .cxx .h .hh .hpp"
)

func rx(exts, re, algo string) srcPattern {
	return srcPattern{exts: exts, re: regexp.MustCompile(re), algo: algo}
}

func rxf(exts, re string, fn func(m []string) []string) srcPattern {
	return srcPattern{exts: exts, re: regexp.MustCompile(re), fn: fn}
}

// rxp is rx for a pattern that counts only outside tests, examples and docs.
func rxp(exts, re, algo string) srcPattern {
	p := rx(exts, re, algo)
	p.prod = true
	return p
}

// algoFromName maps an algorithm-ish word to a report label.
func algoFromName(s string) string {
	u := strings.ToUpper(s)
	switch {
	case strings.Contains(u, "X25519"), strings.Contains(u, "X448"), u == "XDH", strings.Contains(u, "CURVE25519"):
		return "X25519"
	case strings.Contains(u, "ED25519"), strings.Contains(u, "ED448"), strings.Contains(u, "EDDSA"):
		return "EdDSA"
	case strings.Contains(u, "ECDH"):
		return "ECDH"
	case strings.Contains(u, "ECDSA"), u == "EC", u == "ECC", strings.HasPrefix(u, "ES2"), strings.HasPrefix(u, "ES3"), strings.HasPrefix(u, "ES5"):
		return "ECDSA"
	case strings.Contains(u, "RSA"), strings.HasPrefix(u, "RS"), strings.HasPrefix(u, "PS"):
		return "RSA"
	case strings.Contains(u, "DSA"):
		return "DSA"
	case u == "DH", strings.Contains(u, "DIFFIEHELLMAN"):
		return "DH"
	}
	return ""
}

// dotnetType maps a System.Security.Cryptography class name to a label (ECDiffieHellman is ECDH, not DH).
func dotnetType(m []string) []string {
	switch u := strings.ToUpper(m[1]); {
	case strings.HasPrefix(u, "ECDIFFIEHELLMAN"):
		return []string{"ECDH"}
	case strings.HasPrefix(u, "ECDSA"):
		return []string{"ECDSA"}
	case strings.HasPrefix(u, "RSA"):
		return []string{"RSA"}
	case strings.HasPrefix(u, "DSA"):
		return []string{"DSA"}
	}
	return nil
}

func mapNames(m []string) []string {
	var out []string
	for _, part := range regexp.MustCompile(`[\s,()]+`).Split(m[1], -1) {
		if a := algoFromName(strings.TrimSpace(part)); a != "" {
			out = append(out, a)
		}
	}
	return out
}

func one(m []string) []string {
	if a := algoFromName(m[1]); a != "" {
		return []string{a}
	}
	return nil
}

// Platform TLS: code that opens TLS connections through its runtime or a TLS library. The key exchange then
// follows that runtime (classical unless it defaults to a hybrid group), so such code is never "no PKC".
// Comment lines are skipped for these, so URLs in licence headers and docs don't count.
var tlsPatterns = []*regexp.Regexp{
	// an https/wss URL handed to something that connects (a bare URL in a comment, doc string or link is not TLS use)
	regexp.MustCompile("(?i)\\b(?:fetch|request|get|post|put|patch|delete|head|urlopen|download|connect|dial|axios|got|ky|curl|websocket|ws|client|session|http\\w*)\\s*\\(\\s*[\"'`](?:https|wss)://|(?i)\\b(?:url|endpoint|base_?url|host)\\s*[:=]\\s*[\"'`](?:https|wss)://"),
	regexp.MustCompile(`"crypto/tls"|\bListenAndServeTLS\b`),
	regexp.MustCompile(`\brequire\(\s*['"](?:node:)?(?:https|tls|http2)['"]\s*\)|\bfrom\s+['"](?:node:)?(?:https|tls|http2)['"]`),
	regexp.MustCompile(`^\s*(?:import|from)\s+(?:ssl|requests|httpx|urllib3|aiohttp)\b`),
	regexp.MustCompile(`\bjavax\.net\.ssl\b|\bHttpsURLConnection\b|\bjava\.net\.http\.HttpClient\b|\bokhttp3\b`),
	regexp.MustCompile(`\b(?:SslStream|HttpClient|HttpClientHandler|SocketsHttpHandler)\b`),
	regexp.MustCompile(`\b(?:rustls|native_tls|reqwest|hyper_rustls|tokio_rustls)::|\bopenssl::ssl\b`),
	regexp.MustCompile(`require\s+['"](?:net/https|openssl)['"]|\bOpenSSL::SSL\b|\buse_ssl\s*[:=]\s*true`),
	regexp.MustCompile(`\bcurl_init\(|\bstream_socket_enable_crypto\(|\bGuzzleHttp\\`),
	regexp.MustCompile(`\bSSL_(?:CTX_new|connect|accept|new)\(|\bmbedtls_ssl_\w+\(|\bwolfSSL_\w+\(`),
}

const maxTLSEvidence = 3
const maxNoteEvidence = 6

var nonProductDirs = map[string]bool{"test": true, "tests": true, "__tests__": true, "spec": true, "specs": true, "e2e": true,
	"testdata": true, "fixtures": true, "__fixtures__": true, "examples": true, "example": true, "samples": true, "sample": true,
	"demo": true, "demos": true, "docs": true, "doc": true, "benchmark": true, "benchmarks": true, "playground": true, "playgrounds": true,
	// Gradle and Android test source sets (src/javaRestTest/…, src/internalClusterTest/…) and QA suites
	"javaresttest": true, "yamlresttest": true, "internalclustertest": true, "integtest": true, "integrationtest": true,
	"testfixtures": true, "functionaltest": true, "inttest": true, "androidtest": true, "unittest": true, "qa": true,
	"test-fixtures": true, "test_fixtures": true, "test-data": true, "test_data": true, "test-resources": true}

// nonProductPath: tests, examples, docs and playgrounds. Their TLS use or base images say nothing about what ships.
func nonProductPath(rel string) bool {
	parts := strings.Split(filepath.ToSlash(rel), "/")
	for _, p := range parts[:len(parts)-1] {
		if nonProductDirs[strings.ToLower(p)] {
			return true
		}
	}
	n := strings.ToLower(parts[len(parts)-1])
	return strings.Contains(n, ".test.") || strings.Contains(n, ".spec.") || strings.HasSuffix(n, "_test.go") || strings.HasPrefix(n, "test_")
}

func commentLine(t string) bool {
	return strings.HasPrefix(t, "//") || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "*") || strings.HasPrefix(t, "/*") ||
		strings.HasPrefix(t, "<!--") || strings.HasPrefix(t, "--") || strings.HasPrefix(t, "\"\"\"")
}

var sourcePatterns = []srcPattern{
	// Go
	rx(".go", `"crypto/rsa"`, "RSA"),
	rx(".go", `"crypto/ecdsa"`, "ECDSA"),
	rx(".go", `"crypto/ecdh"`, "ECDH"),
	rx(".go", `"crypto/ed25519"`, "EdDSA"),
	rx(".go", `"crypto/dsa"`, "DSA"),
	rx(".go", `"golang\.org/x/crypto/curve25519"`, "X25519"),
	rx(".go", `"golang\.org/x/crypto/ed25519"`, "EdDSA"),
	rx(".go", `"golang\.org/x/crypto/ssh"`, "X25519"),
	rx(".go", `"golang\.org/x/crypto/nacl/box"`, "X25519"),
	rx(".go", `"golang\.org/x/crypto/nacl/sign"`, "EdDSA"),
	rx(".go", `jwt\.SigningMethod(?:RS|PS)\d+`, "RSA"),
	rx(".go", `jwt\.SigningMethodES\d+`, "ECDSA"),
	rx(".go", `jwt\.SigningMethodEdDSA`, "EdDSA"),

	// JavaScript / TypeScript
	rxf(jsExts, `generateKeyPair(?:Sync)?\(\s*['"](rsa|rsa-pss|ec|ed25519|ed448|x25519|x448|dsa|dh)['"]`, func(m []string) []string {
		switch m[1] {
		case "ec":
			return []string{"ECDSA"}
		case "dh":
			return []string{"DH"}
		}
		return one(m)
	}),
	rx(jsExts, `\bcreateECDH\(`, "ECDH"),
	rx(jsExts, `\b(?:createDiffieHellman(?:Group)?|getDiffieHellman)\(`, "DH"),
	rx(jsExts, `\b(?:public|private)(?:Encrypt|Decrypt)\(`, "RSA"),
	rx(jsExts, `\bcreateSign\(\s*['"]RSA-SHA`, "RSA"),
	rxf(jsExts, `['"](RSA-OAEP|RSA-PSS|RSASSA-PKCS1-v1_5|ECDSA|ECDH|Ed25519|X25519)['"]`, one),
	rx(jsExts, `\bforge\.pki\.rsa\b`, "RSA"),

	// JWT algorithm names in any language
	rxf("", `['"]((?:RS|PS)(?:256|384|512))['"]`, one),
	rxf("", `['"](ES(?:256K?|384|512))['"]`, one),
	rx("", `['"]EdDSA['"]`, "EdDSA"),

	// Python
	rxf(".py", `cryptography\.hazmat\.primitives\.asymmetric\s+import\s+(.+)`, mapNames),
	rxf(".py", `cryptography\.hazmat\.primitives\.asymmetric\.(\w+)`, one),
	rxf(".py", `Crypt(?:o|odome)\.PublicKey(?:\.|\s+import\s+)(RSA|ECC|DSA)`, one),
	rx(".py", `^\s*(?:import|from)\s+rsa\b`, "RSA"),
	rx(".py", `^\s*(?:import|from)\s+ecdsa\b`, "ECDSA"),
	rx(".py", `\bnacl\.public\b`, "X25519"),
	rx(".py", `\bnacl\.signing\b`, "EdDSA"),

	// Java / Kotlin
	rxf(javaExts, `(?:KeyPairGenerator|KeyFactory|KeyAgreement|Signature|Cipher)\.getInstance\(\s*"([^"/]+)`, func(m []string) []string {
		u := strings.ToUpper(m[1])
		switch {
		case strings.HasPrefix(u, "AES"), strings.HasPrefix(u, "HMAC"), strings.HasPrefix(u, "CHACHA"), strings.HasPrefix(u, "DES"):
			return nil
		case strings.HasSuffix(u, "WITHRSA") || strings.Contains(u, "WITHRSA/"):
			return []string{"RSA"}
		case strings.HasSuffix(u, "WITHECDSA"):
			return []string{"ECDSA"}
		case strings.HasSuffix(u, "WITHDSA"):
			return []string{"DSA"}
		case u == "DIFFIEHELLMAN":
			return []string{"DH"}
		}
		return one(m)
	}),

	// Rust
	rx(".rs", `\buse\s+rsa::|\brsa::(?:RsaPrivateKey|RsaPublicKey|Pkcs1v15|Oaep)`, "RSA"),
	rx(".rs", `\b(?:p256|p384|k256)::`, "ECDSA"),
	rx(".rs", `\bed25519_dalek\b`, "EdDSA"),
	rx(".rs", `\bx25519_dalek\b`, "X25519"),
	rx(".rs", `\bring::signature::.*\b(?:RSA_\w+|RsaKeyPair)`, "RSA"),
	rx(".rs", `\b(?:ECDSA_P\w+|EcdsaKeyPair)\b`, "ECDSA"),
	rx(".rs", `\bEd25519KeyPair\b`, "EdDSA"),
	rx(".rs", `\bring::agreement\b`, "ECDH"),

	// Ruby
	rxf(".rb", `OpenSSL::PKey::(RSA|EC|DSA|DH)\b`, one),
	rx(".rb", `\bEd25519::`, "EdDSA"),
	rx(".rb", `RbNaCl::(?:Box|PrivateKey)`, "X25519"),
	rx(".rb", `RbNaCl::Signatures`, "EdDSA"),

	// PHP
	rx(".php", `\bopenssl_(?:pkey_new|sign|verify|public_encrypt|private_decrypt|private_encrypt|public_decrypt|seal)\(`, "RSA"),
	rx(".php", `\bsodium_crypto_(?:box|kx|scalarmult)`, "X25519"),
	rx(".php", `\bsodium_crypto_sign`, "EdDSA"),
	rxf(".php", `phpseclib\d?\\Crypt\\(RSA|EC|DSA|DH)\b`, one),

	// C#
	rx(dotnetExts, `\b(?:RSA\.Create|RSACryptoServiceProvider|RSACng|RSAOpenSsl)\b`, "RSA"),
	rx(dotnetExts, `\bECDsa(?:\.Create|Cng|OpenSsl)\b`, "ECDSA"),
	rx(dotnetExts, `\bECDiffieHellman\b`, "ECDH"),
	rx(dotnetExts, `\b(?:DSA\.Create|DSACryptoServiceProvider)\b`, "DSA"),
	// Fully-qualified type references: how compiled NuGet assemblies read once tools/dotnet_meta.py lists
	// their metadata (RSAParameters, RSASignaturePadding etc. don't match: no word boundary after the name).
	rxf(dotnetExts, `\bSystem\.Security\.Cryptography\.(RSA|RSACng|RSAOpenSsl|RSACryptoServiceProvider|ECDsa|ECDsaCng|ECDsaOpenSsl|ECDiffieHellman|ECDiffieHellmanCng|ECDiffieHellmanOpenSsl|DSA|DSACng|DSAOpenSsl|DSACryptoServiceProvider)\b`, dotnetType),
	rxf(dotnetExts, `\bGet(RSA|ECDsa|ECDiffieHellman|DSA)(?:Public|Private)Key\b`, dotnetType),
	// BouncyCastle for .NET, by namespace (metadata) or by construction (source)
	rx(dotnetExts, `\bOrg\.BouncyCastle\.Crypto\.(?:Engines\.Rsa\w*|Signers\.(?:RsaDigestSigner|PssSigner)|Generators\.RsaKeyPairGenerator|Parameters\.Rsa\w*)|\bnew\s+(?:Rsa(?:Blinded)?Engine|RsaDigestSigner|RsaKeyPairGenerator)\b`, "RSA"),
	rx(dotnetExts, `\bOrg\.BouncyCastle\.Crypto\.(?:Signers\.ECDsaSigner|Generators\.ECKeyPairGenerator|Parameters\.EC(?:Private|Public)KeyParameters)|\bnew\s+(?:ECDsaSigner|ECKeyPairGenerator)\b`, "ECDSA"),
	rx(dotnetExts, `\bOrg\.BouncyCastle\.Crypto\.Agreement\.ECDH\w*Agreement|\bnew\s+ECDH\w*Agreement\b`, "ECDH"),
	rx(dotnetExts, `\bOrg\.BouncyCastle\.Crypto\.(?:Agreement\.X25519Agreement|Parameters\.X25519\w+)|\bnew\s+X25519Agreement\b`, "X25519"),
	rx(dotnetExts, `\bOrg\.BouncyCastle\.Crypto\.(?:Signers\.Ed25519\w*|Parameters\.Ed25519\w+)|\bnew\s+Ed25519Signer\b`, "EdDSA"),
	rx(dotnetExts, `\bOrg\.BouncyCastle\.Crypto\.Agreement\.DHBasicAgreement|\bnew\s+DHBasicAgreement\b`, "DH"),

	// C / C++: OpenSSL, Windows CNG (BCrypt/NCrypt), mbedTLS, wolfSSL, libsodium
	rx(cExts, `\b(?:RSA_generate_key(?:_ex)?|RSA_(?:public|private)_(?:encrypt|decrypt)|RSA_sign|RSA_verify|EVP_PKEY_RSA(?:_PSS)?|EVP_RSA_gen)\b`, "RSA"),
	rx(cExts, `\b(?:EC_KEY_new_by_curve_name|ECDSA_(?:do_)?sign|ECDSA_(?:do_)?verify|EVP_PKEY_EC)\b`, "ECDSA"),
	rx(cExts, `\b(?:ECDH_compute_key|EVP_PKEY_derive)\b`, "ECDH"),
	rx(cExts, `\b(?:EVP_PKEY_ED25519|EVP_PKEY_ED448|ED25519_sign|crypto_sign_(?:detached|keypair|open))\b`, "EdDSA"),
	rx(cExts, `\b(?:EVP_PKEY_X25519|EVP_PKEY_X448|X25519\(|crypto_box_(?:easy|keypair|open_easy)|crypto_scalarmult(?:_base)?)\b`, "X25519"),
	rx(cExts, `\b(?:DH_generate_key|DH_compute_key|EVP_PKEY_DH)\b`, "DH"),
	rx(cExts, `\b(?:DSA_generate_key|DSA_sign|EVP_PKEY_DSA)\b`, "DSA"),
	rx(cExts, `\b(?:BCRYPT|NCRYPT)_RSA(?:_SIGN)?_ALGORITHM\b`, "RSA"),
	rx(cExts, `\b(?:BCRYPT|NCRYPT)_ECDSA(?:_P(?:256|384|521))?_ALGORITHM\b`, "ECDSA"),
	rx(cExts, `\b(?:BCRYPT|NCRYPT)_ECDH(?:_P(?:256|384|521))?_ALGORITHM\b`, "ECDH"),
	rx(cExts, `\b(?:BCRYPT|NCRYPT)_DH_ALGORITHM\b`, "DH"),
	rx(cExts, `\b(?:BCRYPT|NCRYPT)_DSA_ALGORITHM\b`, "DSA"),
	rx(cExts, `\bmbedtls_rsa_\w+\(`, "RSA"),
	rx(cExts, `\bmbedtls_ecdsa_\w+\(`, "ECDSA"),
	rx(cExts, `\bmbedtls_ecdh_\w+\(`, "ECDH"),
	rx(cExts, `\bwc_Rsa\w+\(`, "RSA"),
	rx(cExts, `\bwc_ecc_\w+\(`, "ECDSA"),

	// Implementations, any language: code that *is* the algorithm rather than calling it. Every ECC
	// implementation carries its curve's field prime or group order; key types have fixed OIDs.
	rx("", `(?i)ffffffff[\s_]*00000001[\s_]*00000000[\s_]*00000000[\s_]*00000000[\s_]*ffffffff[\s_]*ffffffff[\s_]*ffffffff|ffffffff[\s_]*00000000[\s_]*ffffffff[\s_]*ffffffff[\s_]*bce6faad[\s_]*a7179e84[\s_]*f3b9cac2[\s_]*fc632551`, "ECDSA"), // P-256 prime / order
	rx("", `(?i)ffffffff[\s_]*ffffffff[\s_]*ffffffff[\s_]*ffffffff[\s_]*ffffffff[\s_]*ffffffff[\s_]*ffffffff[\s_]*fffffffe[\s_]*ffffffff[\s_]*00000000[\s_]*00000000[\s_]*ffffffff`, "ECDSA"),                                                    // P-384 prime
	rx("", `(?i)ffffffff[\s_]*ffffffff[\s_]*ffffffff[\s_]*ffffffff[\s_]*ffffffff[\s_]*ffffffff[\s_]*fffffffe[\s_]*fffffc2f|ffffffff[\s_]*ffffffff[\s_]*ffffffff[\s_]*fffffffe[\s_]*baaedce6[\s_]*af48a03b[\s_]*bfd25e8c[\s_]*d0364141`, "ECDSA"), // secp256k1 prime / order
	rx("", `(?i)7fffffff[\s_]*ffffffff[\s_]*ffffffff[\s_]*ffffffff[\s_]*ffffffff[\s_]*ffffffff[\s_]*ffffffff[\s_]*ffffffed|57896044618658097711785492504343953926634992332820282019728792003956564819949`, "X25519"),                             // 2^255-19
	rx("", `(?i)10000000[\s_]*00000000[\s_]*00000000[\s_]*00000000[\s_]*14def9de[\s_]*a2f79cd6[\s_]*5812631a[\s_]*5cf5d3ed|4666666666666666666666666666666666666666666666666666666666666658`, "EdDSA"),                                           // Ed25519 order / base point
	rx("", `\b1\.2\.840\.113549\.1\.1\.1\b|(?i)2a864886f70d010101|\brsaEncryption\b`, "RSA"),
	rx("", `\b1\.2\.840\.10045\.2\.1\b|(?i)2a8648ce3d0201|\bid-ecPublicKey\b`, "ECDSA"),
	rx("", `\b1\.3\.101\.11[23]\b`, "EdDSA"),
	rx("", `\b1\.3\.101\.11[01]\b`, "X25519"),
	rxf("", `['"](P-256|P-384|P-521|secp256k1|secp256r1|secp384r1|prime256v1|Ed25519|Ed448|X25519|X448|RS256|RS384|RS512|PS256|PS384|PS512|ES256K?|ES384|ES512|EdDSA|ECDH-ES|RSA-OAEP(?:-256)?)['"]`, func(m []string) []string {
		u := strings.ToUpper(m[1])
		switch {
		case strings.HasPrefix(u, "ECDH"), u == "X25519", u == "X448":
			return []string{"ECDH"}
		case strings.HasPrefix(u, "RSA-OAEP"):
			return []string{"RSA"}
		}
		return one(m)
	}),

	// Written from scratch (no crypto API to match): RSA classes of pure-JS libraries such as jsrsasign.
	rx(jsExts, `\bnew\s+RSAKey\s*\(|\bRSAKey\.prototype\b|\bKJUR\.crypto\.(?:Signature|Cipher)\b`, "RSA"),
	// Key material and key-type names: code that reads or writes classical keys. Product code only.
	rxp("", `-----BEGIN RSA (?:PUBLIC|PRIVATE) KEY-----`, "RSA"),
	rxp("", `-----BEGIN EC (?:PRIVATE KEY|PARAMETERS)-----`, "ECDSA"),
	rxp("", `-----BEGIN DSA PRIVATE KEY-----`, "DSA"),
	rxp("", `['"]ssh-rsa['"]`, "RSA"),
	rxp("", `['"]ssh-ed25519['"]`, "EdDSA"),
	rxp("", `['"]ecdsa-sha2-nistp(?:256|384|521)['"]`, "ECDSA"),

	rx("", `\bnacl\.(?:box|sign|scalarMult)\b|\bcrypto_(?:box|sign|scalarmult|kx)_\w+|\bcrypto_box\b|\bcrypto_sign\b`, "X25519"),

	// Post-quantum markers, any language
	{re: regexp.MustCompile(`(?i)\b(ml[-_]?kem\w*|kyber\w*|x25519mlkem768|sntrup761\w*|ml[-_]?dsa\d*|dilithium\d*|slh[-_]?dsa|sphincs\+?|liboqs|OQS_KEM\w*|OQS_SIG\w*|BCRYPT_MLKEM_ALGORITHM|BCRYPT_MLDSA_ALGORITHM|EVP_PKEY_ML_KEM\w*)\b|crypto/mlkem|@noble/post-quantum|circl/(?:kem|sign)/`), pq: true,
		fn: func(m []string) []string {
			u := strings.ToUpper(m[0])
			switch {
			case strings.Contains(u, "DSA") || strings.Contains(u, "DILITHIUM") || strings.Contains(u, "SIGN/"):
				if strings.Contains(u, "SLH") {
					return []string{"SLH-DSA"}
				}
				return []string{"ML-DSA"}
			case strings.Contains(u, "SPHINCS"):
				return []string{"SLH-DSA"}
			case strings.Contains(u, "SNTRUP"):
				return []string{"sntrup761"}
			case strings.Contains(u, "KEM") || strings.Contains(u, "KYBER"):
				return []string{"ML-KEM"}
			}
			return []string{"PQ"}
		}},
}

type scanResult struct {
	Scanned   bool
	Classical map[string]bool
	PQ        bool
	Evidence  []Evidence
	TLS       []Evidence     // TLS connections made through the platform: not a finding, but it rules out "no PKC"
	Files     int            // code files read
	Skipped   map[string]int // code files not read, by reason (skipOverSize, skipOverCount, skipUnreadable)
	SkippedAt []SkippedFile  // the first few, for the local report
	Config    int            // configuration, key and certificate files read (counted apart from code)
	// Every hit counts toward these, though only the first few are kept as evidence.
	Counts       map[string]*AlgoCount
	Notes        map[string]*AlgoCount // symmetric ciphers (AES-128, DES, 3DES, RC4): reported, never the status
	NoteEvidence []Evidence
	// Code files in folders skipped on purpose (test fixtures, build output, hidden folders), by kind.
	SkippedFolders map[string]int
	// Code files in languages the scanner has no patterns for, by extension.
	Unread map[string]int

	classicalHits, pqHits int
}

// AlgoCount is how often an algorithm was found: lines, and files they are in.
type AlgoCount struct {
	Places int `json:"places"`
	Files  int `json:"files"`
}

func (r scanResult) Status() string {
	n := len(r.Classical)
	switch {
	case n > 0 && r.PQ:
		return "pq-optional"
	case n > 0:
		return "vulnerable"
	case r.PQ:
		return "pq-ready"
	case r.Scanned:
		return "clean"
	}
	return "unknown"
}

func (r scanResult) Algorithms() []string {
	var out []string
	for a := range r.Classical {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

const (
	maxEvidence      = 10
	maxPQEvidence    = 4        // post-quantum hits get their own slots so they are never crowded out
	maxFileBytes     = 32 << 20 // generated headers and test vectors run to tens of MB; anything larger is counted as skipped
	packageFileBytes = 32 << 20
	maxMatchLen      = 160
)

// maxFiles is a safety stop for pathological trees, not a sampling limit: anything past it is counted as skipped,
// and a scan that skipped anything can never prove "no public-key crypto".
var maxFiles = 400000

// Why a code file was not read. Every skip is counted and reported; none is silent.
const (
	skipOverSize   = "over_size"   // larger than the per-file limit
	skipOverCount  = "over_count"  // past maxFiles
	skipUnreadable = "unreadable"  // could not be opened or read
	skipNotFetched = "not_fetched" // left out when the repo was downloaded for scanning (see unfetchedFile)
)

// unfetchedFile is written by tools/fetch_tree.py into a downloaded tree: {"over_size": [paths]} of code files it
// did not download. They were never on disk, so the walk cannot see them; the scanner counts them from this note.
const unfetchedFile = ".pqindex-unfetched.json"

func readUnfetched(root string) []string {
	b, err := os.ReadFile(filepath.Join(root, unfetchedFile))
	if err != nil {
		return nil
	}
	var u struct {
		OverSize []string `json:"over_size"`
	}
	json.Unmarshal(b, &u)
	return u.OverSize
}

// SkippedFile names a code file that was not read (local report only; never in the shareable file).
type SkippedFile struct {
	File   string `json:"file"`
	Reason string `json:"reason"`
}

const maxSkippedListed = 100

func (r *scanResult) skip(root, path, reason string) {
	r.Skipped[reason]++
	if len(r.SkippedAt) < maxSkippedListed {
		rel, err := filepath.Rel(root, path)
		if err != nil {
			rel = path
		}
		r.SkippedAt = append(r.SkippedAt, SkippedFile{File: filepath.ToSlash(rel), Reason: reason})
	}
}

// minifiedTwin reports whether foo.min.js sits next to foo.js: then it is a copy, and reading foo.js is enough.
func minifiedTwin(path string) bool {
	base := filepath.Base(path)
	i := strings.Index(base, ".min.")
	return i > 0 && fileExists(filepath.Join(filepath.Dir(path), base[:i]+"."+base[i+len(".min."):]))
}

// scanSource regex-scans the code files under dir. Paths in evidence are relative to root.
// Nested dependency directories are skipped, so a package's own code is what gets judged.
// In a published package, dist/, build/ and lib/ are the shipped code, not build output to skip.
var packageSkipDirs = map[string]bool{"node_modules": true, ".git": true, "testdata": true, "fixtures": true, "__fixtures__": true, "__pycache__": true}

func scanSource(root, dir string) scanResult {
	return scanSourceWith(root, dir, skipDirs, maxFileBytes, false)
}

// scanFile reads one file; false means it could not be read to the end.
// ---- reading code ----
//
// A run reads each file once, in parallel, and shares the result with every package scan that covers it (the repo
// root's scan and each nested package's scan overlap). Each pattern is gated by literals any match must contain
// (requiredLiterals), so most lines and most files never reach the regex engine.

type hit struct {
	tls   bool
	label string
	pq    bool
	prod  bool // from a pattern that counts only in product code
	info  bool // a symmetric-cipher note
	line  int
	match string
}

type fileScan struct {
	once sync.Once
	size int64
	read bool // false: unreadable, or larger than the limit it was asked with
	hits []hit
}

var fileCache sync.Map // absolute path → *fileScan, for this process (one scan)

type gatedPattern struct {
	lits []string // lower-case; a line can only match if it contains one (nil: always try)
}

var tlsGates, srcGates []gatedPattern

func init() {
	sourcePatterns = append(sourcePatterns, extraPatterns...)
	for _, re := range tlsPatterns {
		tlsGates = append(tlsGates, gatedPattern{requiredLiterals(re.String())})
	}
	for _, p := range sourcePatterns {
		srcGates = append(srcGates, gatedPattern{requiredLiterals(p.re.String())})
	}
}

func (g gatedPattern) maybe(lower []byte) bool {
	if g.lits == nil {
		return true
	}
	for _, l := range g.lits {
		if bytes.Contains(lower, []byte(l)) {
			return true
		}
	}
	return false
}

// requiredLiterals returns lower-case strings at least one of which every match of expr contains, or nil when no
// such set can be read off the pattern (then the pattern always runs). Only a superset gate: never drops a match.
func requiredLiterals(expr string) []string {
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return nil
	}
	set, ok := literalSet(re.Simplify())
	if !ok {
		return nil
	}
	return set
}

func literalSet(re *syntax.Regexp) ([]string, bool) {
	switch re.Op {
	case syntax.OpLiteral:
		s := string(asciiLower([]byte(string(re.Rune))))
		return []string{s}, s != ""
	case syntax.OpCapture, syntax.OpPlus:
		return literalSet(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return literalSet(re.Sub[0])
		}
	case syntax.OpConcat:
		var best []string
		bestLen := 0
		for _, sub := range re.Sub {
			set, ok := literalSet(sub)
			if !ok {
				continue
			}
			short := len(set[0])
			for _, x := range set {
				if len(x) < short {
					short = len(x)
				}
			}
			if short > bestLen {
				best, bestLen = set, short
			}
		}
		return best, best != nil
	case syntax.OpAlternate:
		var all []string
		for _, sub := range re.Sub {
			set, ok := literalSet(sub)
			if !ok {
				return nil, false
			}
			all = append(all, set...)
		}
		return all, len(all) > 0
	}
	return nil, false
}

// asciiLower lower-cases A-Z only, keeping every byte where it was (bytes.ToLower can change lengths).
func asciiLower(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return out
}

// readFile scans one file once per run; later callers get the shared result.
func readFile(path, ext string, maxBytes int64) *fileScan {
	v, _ := fileCache.LoadOrStore(path, &fileScan{})
	fsr := v.(*fileScan)
	fsr.once.Do(func() { fsr.scan(path, ext, maxBytes) })
	return fsr
}

func (fsr *fileScan) scan(path, ext string, maxBytes int64) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return
	}
	fsr.size = st.Size()
	if fsr.size > packageFileBytes || fsr.size > maxBytes && maxBytes >= packageFileBytes {
		return
	}
	buf, err := io.ReadAll(io.LimitReader(f, packageFileBytes+1))
	if err != nil {
		return
	}
	fsr.read = true
	if keyExts[ext] {
		fsr.hits = keyFileHits(buf)
		return
	}
	config := configExts[ext]
	if config && fsr.size > configMaxBytes {
		return // a data dump, not configuration
	}
	lower := asciiLower(buf) // same length as buf, so line offsets line up
	var tls []int
	for k, g := range tlsGates {
		if !config && g.maybe(lower) {
			tls = append(tls, k)
		}
	}
	var src []int
	for k, g := range srcGates {
		pat := sourcePatterns[k]
		if pat.exts == "" && config || pat.exts != "" && !strings.Contains(" "+pat.exts+" ", " "+ext+" ") {
			continue // configuration runs only the patterns written for it
		}
		if g.maybe(lower) {
			src = append(src, k)
		}
	}
	if len(tls) == 0 && len(src) == 0 {
		return
	}
	n := 0
	for len(buf) > 0 {
		n++
		var raw, low []byte
		if k := bytes.IndexByte(buf, '\n'); k >= 0 {
			raw, low, buf, lower = buf[:k], lower[:k], buf[k+1:], lower[k+1:]
		} else {
			raw, low, buf, lower = buf, lower, nil, nil
		}
		var line string
		lineOf := func() string {
			if line == "" {
				line = strings.TrimSuffix(string(raw), "\r")
			}
			return line
		}
		for _, k := range tls {
			if !tlsGates[k].maybe(low) || commentLine(strings.TrimSpace(lineOf())) {
				continue
			}
			if tlsPatterns[k].MatchString(lineOf()) {
				fsr.hits = append(fsr.hits, hit{tls: true, line: n, match: trimMatch(lineOf())})
				break
			}
		}
		// A call left open on this line ("getInstance(" then the name on the next) is matched against the lines it
		// spans, up to three more; a match only counts here when it starts on this line and needs the next ones.
		var joined, joinedLow string
		if bytes.Count(raw, []byte("(")) > bytes.Count(raw, []byte(")")) {
			joined, joinedLow = string(raw), string(low)
			for i, rest, restLow := 0, buf, lower; i < 3 && len(rest) > 0; i++ {
				k := bytes.IndexByte(rest, '\n')
				if k < 0 {
					k = len(rest)
				}
				joined += " " + strings.TrimSpace(string(rest[:k]))
				joinedLow += " " + strings.TrimSpace(string(restLow[:k]))
				if strings.Count(joined, "(") <= strings.Count(joined, ")") {
					break
				}
				if k == len(rest) {
					break
				}
				rest, restLow = rest[k+1:], restLow[k+1:]
			}
		}
		for _, k := range src {
			pat := sourcePatterns[k]
			var m []string
			if srcGates[k].maybe(low) {
				if pat.pq && commentLine(strings.TrimSpace(lineOf())) {
					continue // a post-quantum name in a comment (a roadmap, a TODO) is not post-quantum code
				}
				m = pat.re.FindStringSubmatch(lineOf())
			}
			if m == nil && joined != "" && srcGates[k].maybe([]byte(joinedLow)) {
				if ix := pat.re.FindStringSubmatchIndex(joined); ix != nil && ix[0] < len(raw) && ix[1] > len(raw) {
					m = pat.re.FindStringSubmatch(joined[ix[0]:ix[1]])
				}
			}
			if m == nil {
				continue
			}
			labels := []string{pat.algo}
			if pat.fn != nil {
				labels = pat.fn(m)
			}
			for _, a := range labels {
				if a != "" {
					fsr.hits = append(fsr.hits, hit{label: a, pq: pat.pq, prod: pat.prod, info: pat.info, line: n, match: trimMatch(lineOf())})
				}
			}
		}
	}
}

// scanSourceWith judges the code files under dir. Paths in evidence are relative to root.
// productOnly (a published package): crypto found in its tests, examples, docs or benchmarks doesn't count; those
// files ship in the archive but never run for the package's users.
func scanSourceWith(root, dir string, skip map[string]bool, maxBytes int64, productOnly bool) scanResult {
	res := scanResult{Scanned: true, Classical: map[string]bool{}, Skipped: map[string]int{},
		Counts: map[string]*AlgoCount{}, Notes: map[string]*AlgoCount{}, SkippedFolders: map[string]int{}, Unread: map[string]int{}}
	type entry struct{ path, ext string }
	var files, extras []entry
	filepath.WalkDir(dir, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			if path != dir {
				res.skip(root, path, skipUnreadable)
			}
			return nil
		}
		if e.IsDir() {
			if path != dir && (skip[e.Name()] || strings.HasPrefix(e.Name(), ".")) {
				if kind := skippedFolderKind(e.Name()); kind != "" {
					if n := countSkippedFolder(path); n > 0 {
						res.SkippedFolders[kind] += n
					}
				}
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if unreadExts[ext] {
			res.Unread[ext]++
			return nil
		}
		if (configExts[ext] && !notConfig[strings.ToLower(e.Name())]) || keyExts[ext] {
			extras = append(extras, entry{path, ext})
			return nil
		}
		// .d.ts files are type declarations (no code runs); a minified file beside its source is a copy.
		if !codeExts[ext] || strings.HasSuffix(e.Name(), ".d.ts") || minifiedTwin(path) {
			return nil
		}
		files = append(files, entry{path, ext})
		return nil
	})
	if len(files) > maxFiles {
		for _, f := range files[maxFiles:] {
			res.skip(root, f.path, skipOverCount)
		}
		files = files[:maxFiles]
	}
	if len(extras) > maxFiles {
		extras = extras[:maxFiles] // extra evidence only: past the safety stop they are left unread, not counted
	}
	files = append(files, extras...)
	scans := make([]*fileScan, len(files))
	var wg sync.WaitGroup
	next := make(chan int)
	for w := 0; w < runtime.NumCPU(); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				scans[i] = readFile(files[i].path, files[i].ext, maxBytes)
			}
		}()
	}
	for i := range files {
		next <- i
	}
	close(next)
	wg.Wait()
	// Merge in walk order, so the report is the same on every run and machine.
	for i, f := range files {
		fsr := scans[i]
		code := codeExts[f.ext]
		switch {
		case !code && (fsr.size > maxBytes || !fsr.read):
			continue // configuration and key files are extra evidence; one not read is no gap in the code
		case fsr.size > maxBytes:
			res.skip(root, f.path, skipOverSize)
			continue
		case !fsr.read:
			res.skip(root, f.path, skipUnreadable)
			continue
		}
		if code {
			res.Files++
		} else {
			res.Config++
		}
		seen := map[string]bool{}
		rel, err := filepath.Rel(root, f.path)
		if err != nil {
			rel = f.path
		}
		rel = filepath.ToSlash(rel)
		product := !nonProductPath(rel)
		for _, h := range fsr.hits {
			if h.tls {
				if product && len(res.TLS) < maxTLSEvidence {
					res.TLS = append(res.TLS, Evidence{File: rel, Line: h.line, Algorithm: "TLS", Match: h.match})
				}
				continue
			}
			if !product && (productOnly || h.prod) {
				continue
			}
			if h.info {
				c := res.Notes[h.label]
				if c == nil {
					c = &AlgoCount{}
					res.Notes[h.label] = c
				}
				c.Places++
				if !seen["note:"+h.label] {
					seen["note:"+h.label] = true
					c.Files++
				}
				if len(res.NoteEvidence) < maxNoteEvidence && !hasEvidence(res.NoteEvidence, rel, h.line, h.label) {
					res.NoteEvidence = append(res.NoteEvidence, Evidence{File: rel, Line: h.line, Algorithm: h.label, Match: h.match})
				}
				continue
			}
			c := res.Counts[h.label]
			if c == nil {
				c = &AlgoCount{}
				res.Counts[h.label] = c
			}
			c.Places++
			if !seen[h.label] {
				seen[h.label] = true
				c.Files++
			}
			if h.pq {
				res.PQ = true
			} else {
				res.Classical[h.label] = true
			}
			limit, count := maxEvidence, res.classicalHits
			if h.pq {
				limit, count = maxPQEvidence, res.pqHits
			}
			if count < limit && !hasEvidence(res.Evidence, rel, h.line, h.label) {
				res.Evidence = append(res.Evidence, Evidence{File: rel, Line: h.line, Algorithm: h.label, Match: h.match})
				if h.pq {
					res.pqHits++
				} else {
					res.classicalHits++
				}
			}
		}
	}
	return res
}

func hasEvidence(ev []Evidence, file string, line int, algo string) bool {
	for _, e := range ev {
		if e.File == file && e.Line == line && e.Algorithm == algo {
			return true
		}
	}
	return false
}

func trimMatch(s string) string {
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > maxMatchLen {
		s = string(r[:maxMatchLen-1]) + "…"
	}
	return s
}
