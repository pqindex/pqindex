# Changelog

All notable changes to the pqindex scanner. Versions follow [Semantic Versioning](https://semver.org).

## [0.1.0] - 2026-12-10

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
- Prints its results the way a repo's summary page on pqindex.dev reads: are we affected, what did we verify, what
  should we do now, and when will it be complete. One table of what ships (status, halves, next step), with what is
  only in tests or development tooling listed under it. Colour on a terminal; `NO_COLOR` turns it off.
- Binaries for macOS, Linux and Windows, with `SHA256SUMS` and build provenance, and a Homebrew cask
  (`brew install pqindex/tap/pqindex`).
