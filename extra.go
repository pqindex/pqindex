package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

// Files read besides code: configuration and infrastructure that name an algorithm, and key or certificate files.
// They are counted apart from code files (a repo of YAML only still has "no code in a language the scanner reads").
var configExts = map[string]bool{".yaml": true, ".yml": true, ".json": true, ".tf": true, ".hcl": true, ".conf": true, ".properties": true}
var keyExts = map[string]bool{".pem": true, ".crt": true, ".cer": true, ".der": true, ".key": true, ".pub": true}

// Code in languages the scanner has no patterns for. Counted, so a repo partly written in one is flagged and can't be
// shown free of public-key crypto.
var unreadExts = map[string]bool{".hs": true, ".ml": true, ".clj": true, ".cljs": true, ".cljc": true, ".jl": true, ".nim": true,
	".zig": true, ".cr": true, ".elm": true, ".rkt": true, ".scm": true, ".lisp": true, ".tcl": true, ".pas": true, ".f90": true,
	".cob": true, ".hx": true, ".purs": true, ".gleam": true, ".odin": true, ".vala": true, ".ada": true, ".adb": true}

// Generated or package-manager files that are JSON/YAML but never configure crypto.
var notConfig = map[string]bool{"package-lock.json": true, "composer.lock": true, "pipfile.lock": true, "packages.lock.json": true,
	"pnpm-lock.yaml": true, "yarn.lock": true, "bun.lock": true, "tsconfig.json": true, "package.json": true, "composer.json": true}

const configMaxBytes = 2 << 20

const (
	cfgExts   = ".yaml .yml .json .tf .hcl .conf .properties"
	shellExts = ".sh .bash"
	appleExts = ".swift .m .mm"
)

// More languages, crypto named in configuration, and symmetric-cipher notes (info: never decide a status).
var extraPatterns = []srcPattern{
	// Swift / Objective-C: Security framework and CryptoKit
	rx(appleExts, `\bkSecAttrKeyTypeRSA\b|\bkSecKeyAlgorithmRSA\w*`, "RSA"),
	rx(appleExts, `\bkSecAttrKeyType(?:EC|ECSECPrimeRandom)\b|\bkSecKeyAlgorithmECDSA\w*|\bP(?:256|384|521)\.Signing\b`, "ECDSA"),
	rx(appleExts, `\bkSecKeyAlgorithmECDH\w*|\bP(?:256|384|521)\.KeyAgreement\b`, "ECDH"),
	rx(appleExts, `\bCurve25519\.Signing\b`, "EdDSA"),
	rx(appleExts, `\bCurve25519\.KeyAgreement\b`, "X25519"),
	// Dart: pointycastle and package:cryptography
	rx(".dart", `\b(?:RSAKeyGenerator|RSASigner|RSAEngine|RsaPss|RsaSsaPkcs1v15)\b`, "RSA"),
	rx(".dart", `\b(?:ECDSASigner|ECKeyGenerator)\b|\bEcdsa\.p(?:256|384|521)\b`, "ECDSA"),
	rx(".dart", `\bEcdh\.p(?:256|384|521)\b`, "ECDH"),
	rx(".dart", `\bEd25519\(\)`, "EdDSA"),
	rx(".dart", `\bX25519\(\)`, "X25519"),
	// Shell: keys made with the openssl and ssh-keygen tools
	rx(shellExts, `\bopenssl\s+genrsa\b|\bopenssl\s+req\b.*-newkey\s+rsa`, "RSA"),
	rx(shellExts, `\bopenssl\s+ecparam\b`, "ECDSA"),
	rxf(shellExts, `\bopenssl\s+genpkey\b.*-algorithm\s+(\w+)`, one),
	rxf(shellExts, `\bssh-keygen\b.*-t\s+(rsa|ecdsa|ed25519|dsa)\b`, one),

	// Elixir / Erlang: OTP public_key and crypto, JOSE
	rx(".ex .exs .erl .hrl", `public_key[:.]generate_key\(\s*\{:?rsa\b|crypto[:.]sign\(\s*:?rsa\b|JOSE\.JWK\.generate_key\(\s*\{:rsa`, "RSA"),
	rx(".ex .exs .erl .hrl", `\{:?namedCurve\b|crypto[:.]sign\(\s*:?ecdsa\b|JOSE\.JWK\.generate_key\(\s*\{:ec\b`, "ECDSA"),
	rx(".ex .exs .erl .hrl", `crypto[:.]generate_key\(\s*:?ecdh\b|crypto[:.]compute_key\(\s*:?ecdh\b`, "ECDH"),
	rx(".ex .exs .erl .hrl", `crypto[:.]generate_key\(\s*:?eddsa\b|crypto[:.]sign\(\s*:?eddsa\b`, "EdDSA"),
	// Lua (luaossl / lua-openssl)
	rxf(".lua", `pkey\.new\s*[({]\s*\{?\s*type\s*=\s*["'](rsa|ec|ed25519|x25519)["']`, func(m []string) []string {
		if strings.EqualFold(m[1], "ec") {
			return []string{"ECDSA"}
		}
		return one(m)
	}),
	// Perl
	rx(".pl .pm", `\bCrypt::(?:OpenSSL::RSA|PK::RSA|RSA)\b`, "RSA"),
	rx(".pl .pm", `\bCrypt::PK::ECC\b`, "ECDSA"),
	rx(".pl .pm", `\bCrypt::PK::Ed25519\b`, "EdDSA"),
	rx(".pl .pm", `\bCrypt::PK::X25519\b`, "X25519"),
	rx(".pl .pm", `\bCrypt::(?:PK|OpenSSL)::DSA\b`, "DSA"),
	// R (the openssl package)
	rx(".r", `\b(?:openssl::)?rsa_keygen\(`, "RSA"),
	rx(".r", `\b(?:openssl::)?ec_keygen\(`, "ECDSA"),
	rx(".r", `\b(?:openssl::)?ed25519_keygen\(`, "EdDSA"),
	// Solidity: signature recovery is secp256k1 ECDSA
	rx(".sol", `\becrecover\s*\(|\bECDSA\.(?:recover|tryRecover)\b`, "ECDSA"),

	// Configuration and infrastructure (product paths only: examples and tests are full of sample settings)
	cfg(`(?i)["']?\b(?:alg|algorithm|signing_?algorithm|jwt_?algorithm)["']?\s*[:=]\s*["']?((?:RS|PS|ES)(?:256|384|512)|EdDSA)\b`, one),
	cfg(`(?i)["']?\b(?:key_?algorithm|privateKey\.algorithm|key_?type)["']?\s*[:=]\s*["']?(RSA|EC|ECDSA|Ed25519)\b`, one),
	cfg(`^\s*algorithm:\s*["']?(RSA|ECDSA|Ed25519)\b`, one), // cert-manager privateKey.algorithm
	cfg(`\b(?:key_spec|customer_master_key_spec|algorithm|key_type)\s*=\s*"(RSA[\w-]*|EC[\w-]*|ECDSA|ED25519)"`, func(m []string) []string {
		u := strings.ToUpper(m[1])
		switch {
		case strings.HasPrefix(u, "RSA"):
			return []string{"RSA"}
		case strings.HasPrefix(u, "EC"):
			return []string{"ECDSA"}
		case u == "ED25519":
			return []string{"EdDSA"}
		}
		return nil
	}),
	cfg(`\b(?:ssl_ecdh_curve|jdk\.tls\.namedGroups|SSLOpenSSLConfCmd\s+Curves)\b[\s=:]+([\w:,\s-]+)`, func(m []string) []string {
		if strings.Contains(strings.ToUpper(m[1]), "MLKEM") {
			return nil // the post-quantum marker reports the hybrid group
		}
		return []string{"ECDH"}
	}),
	{exts: cfgExts, re: regexp.MustCompile(`(?i)\bx25519mlkem768\b|\bsecp256r1mlkem768\b`), pq: true, prod: true, fn: func([]string) []string { return []string{"ML-KEM"} }},

	// Symmetric notes: a quantum computer weakens these (AES-128) or they are already broken (DES, 3DES, RC4).
	info(`(?i)\baes[-_]?128\b`, "AES-128"),
	info(`(?i)\b(?:3des|des[-_]?ede3?|desede|triple[-_]?des)\b`, "3DES"),
	info(`(?i)\bdes[-_](?:cbc|ecb|cfb|ofb)\b|getInstance\(\s*"DES[/"]|\bEVP_des_(?:cbc|ecb|cfb|ofb)\b|\bDES\.new\(`, "DES"),
	info(`(?i)\brc4\b|\barcfour\b|\bARC4\.new\(`, "RC4"),
}

func cfg(re string, fn func([]string) []string) srcPattern {
	p := rxf(cfgExts, re, fn)
	p.prod = true
	return p
}

func info(re, label string) srcPattern {
	p := rx("", re, label)
	p.info, p.prod = true, true
	return p
}

// keyFileHits reads a key or certificate file and names its public-key algorithm. Only the header line is kept as
// evidence: never key material.
func keyFileHits(buf []byte) []hit {
	var out []hit
	add := func(label, what string, line int) {
		out = append(out, hit{label: label, prod: true, line: line, match: what})
	}
	lineOf := func(off int) int { return bytes.Count(buf[:off], []byte("\n")) + 1 }
	rest, off := buf, 0
	for {
		blk, next := pem.Decode(rest)
		if blk == nil {
			break
		}
		start := off + bytes.Index(rest, []byte("-----BEGIN"))
		off += len(rest) - len(next)
		rest = next
		header := "-----BEGIN " + blk.Type + "-----"
		switch blk.Type {
		case "CERTIFICATE":
			if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
				if a := keyAlgo(c.PublicKey); a != "" {
					add(a, header+" ("+a+" key)", lineOf(start))
				}
			}
		case "PUBLIC KEY":
			if k, err := x509.ParsePKIXPublicKey(blk.Bytes); err == nil {
				if a := keyAlgo(k); a != "" {
					add(a, header, lineOf(start))
				}
			}
		case "PRIVATE KEY":
			if k, err := x509.ParsePKCS8PrivateKey(blk.Bytes); err == nil {
				if a := keyAlgo(k); a != "" {
					add(a, header, lineOf(start))
				}
			}
		case "RSA PRIVATE KEY", "RSA PUBLIC KEY":
			add("RSA", header, lineOf(start))
		case "EC PRIVATE KEY":
			add("ECDSA", header, lineOf(start))
		case "DSA PRIVATE KEY":
			add("DSA", header, lineOf(start))
		case "OPENSSH PRIVATE KEY":
			for _, k := range []struct{ name, label string }{{"ssh-rsa", "RSA"}, {"ssh-ed25519", "EdDSA"}, {"ecdsa-sha2", "ECDSA"}, {"ssh-dss", "DSA"}} {
				if bytes.Contains(blk.Bytes, []byte(k.name)) {
					add(k.label, header, lineOf(start))
					break
				}
			}
		}
	}
	if len(out) == 0 { // a DER certificate, or SSH public keys ("ssh-rsa AAAA… comment")
		if c, err := x509.ParseCertificate(buf); err == nil {
			if a := keyAlgo(c.PublicKey); a != "" {
				add(a, "DER certificate ("+a+" key)", 1)
			}
		}
		for i, l := range strings.Split(string(buf), "\n") {
			f := strings.Fields(l)
			if len(f) < 2 {
				continue
			}
			switch {
			case f[0] == "ssh-rsa":
				add("RSA", "ssh-rsa public key", i+1)
			case f[0] == "ssh-ed25519":
				add("EdDSA", "ssh-ed25519 public key", i+1)
			case strings.HasPrefix(f[0], "ecdsa-sha2-"):
				add("ECDSA", f[0]+" public key", i+1)
			case f[0] == "ssh-dss":
				add("DSA", "ssh-dss public key", i+1)
			}
		}
	}
	return out
}

func keyAlgo(k any) string {
	switch v := k.(type) {
	case *rsa.PublicKey, *rsa.PrivateKey:
		return "RSA"
	case *ecdsa.PublicKey, *ecdsa.PrivateKey:
		return "ECDSA"
	case ed25519.PublicKey, ed25519.PrivateKey:
		return "EdDSA"
	case *ecdh.PublicKey:
		if v.Curve() == ecdh.X25519() {
			return "X25519"
		}
		return "ECDH"
	case *ecdh.PrivateKey:
		if v.Curve() == ecdh.X25519() {
			return "X25519"
		}
		return "ECDH"
	}
	return ""
}

// Folders the scan skips on purpose, by why. Dependency trees (node_modules, vendor, virtualenvs) and version control
// are not counted: dependencies are judged through the catalogue, and .git holds no source of its own.
func skippedFolderKind(name string) string {
	switch name {
	case "testdata", "fixtures", "__fixtures__", "fixture_repos":
		return "fixtures"
	case "dist", "build", "target":
		return "build_output"
	case "node_modules", "vendor", ".venv", "venv", "__pycache__", ".git", ".hg", ".svn":
		return ""
	}
	if strings.HasPrefix(name, ".") {
		return "hidden"
	}
	return ""
}

var folderSeen sync.Map // absolute path → counted (nested package scans walk the same folders)

// countSkippedFolder counts the code files under a folder the scan skips, once per folder per run.
func countSkippedFolder(path string) int {
	if _, dup := folderSeen.LoadOrStore(path, true); dup {
		return 0
	}
	n := 0
	filepath.WalkDir(path, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if e.IsDir() {
			if p != path && (e.Name() == "node_modules" || e.Name() == ".git") {
				return filepath.SkipDir
			}
			return nil
		}
		if codeExts[strings.ToLower(filepath.Ext(p))] {
			n++
		}
		return nil
	})
	return n
}
