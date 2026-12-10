# Changelog

All notable changes to the pqindex scanner. Versions follow [Semantic Versioning](https://semver.org).

## [0.1.0] - unreleased

The first public release.

- Scans a repository's manifests, lockfiles and source code for dependencies that rely on quantum-vulnerable
  public-key crypto (RSA, elliptic curves, Diffie-Hellman).
- Fills in dependency trees for manifests without a lockfile from the public registries (npm, PyPI, Maven Central,
  nuget.org, crates.io, Packagist, pub.dev). Only packages the built-in rules list are looked up unless you add
  `--resolve`; private packages never are.
- Checks runtimes (Go, Node.js, the JDK, OpenSSL) and their TLS settings locally, including `GODEBUG`, `//go:debug`
  and TLS group lists pinned in Node, Java, OpenSSL, nginx, Apache and HAProxy configuration, and settles packages
  that follow the runtime from the runtime the repo declares.
- Writes `pq-report.json` (stays on your machine) and `pq-public.json` (public packages only, no file paths).
- Compares the public package list with pqindex.dev only when you say yes or pass `--compare`; `--no-compare` and
  `--offline` turn it off.
- Binaries for macOS, Linux and Windows, with `SHA256SUMS`.
