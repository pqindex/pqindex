# pqindex

`pqindex` scans a repository for dependencies that rely on quantum-vulnerable public-key crypto: RSA, elliptic
curves and Diffie-Hellman. It reads your manifests and lockfiles, looks each package up in the
[pqindex.dev](https://pqindex.dev) catalogue, and tells you which ones are post-quantum ready, which can be with a
setting or an upgrade, and which can't yet.

It's a planning tool, not an alarm. Most of what it finds is ordinary migration work: knowing where classical
crypto sits in your supply chain is the first step.

## Install

From a release (macOS, Linux, Windows): download the binary for your platform from
[Releases](https://github.com/pqindex/pqindex/releases) and check it against `SHA256SUMS`.

With Go 1.26 or later:

```sh
go install github.com/pqindex/pqindex@latest
```

## Use

```sh
pqindex scan                 # the repository in this folder
pqindex scan path/to/repo
pqindex scan --offline       # no network at all
pqindex help                 # every flag
```

It writes two files:

- `pq-report.json`: everything it found. It stays on your machine.
- `pq-public.json`: public packages only, with no file paths, so it's safe to share.

## What the statuses mean

Every package has two halves: key exchange and encryption (at risk today from "harvest now, decrypt later"),
and signatures and identity. A package's status is its worse half.

| Status | Meaning |
|---|---|
| RSA/ECC | Uses classical public-key crypto with no post-quantum option yet. |
| PQ available | A post-quantum option exists for at least one use, but nothing is post-quantum by default. |
| Partial | One half is post-quantum by default, the other is not. |
| PQ-ready | Every public-key use is post-quantum by default. |
| No PKC | Uses no public-key crypto. |

It also reads runtime settings that override a version's defaults, such as a Go program's `GODEBUG` and
`//go:debug` lines, or a TLS group list pinned in Node, Java, OpenSSL, nginx, Apache or HAProxy configuration. Each
finding cites the file and line.

## What leaves your machine

- **The catalogue.** It's fetched from pqindex.dev on each run and saved; an unchanged catalogue isn't downloaded
  again. `--offline` uses the saved copy, else the one built into the binary.
- **Package names, only to fill in missing dependency trees.** When a manifest has no lockfile, the scanner asks
  the public registries (npm, PyPI, Maven Central, nuget.org, crates.io, Packagist, pub.dev) what those packages
  depend on. Only packages the public catalogue already lists are sent. A dependency it doesn't know, which may be
  your company's own, is never sent unless you add `--resolve`. Packages marked private (`--private '@acme/*'`, or
  from a private registry) are never sent. `--no-resolve` turns this off.
- **Nothing about your code.** Source files, paths and results stay local.

The scanner never updates itself. When a newer release is out, the scan ends with a one-line notice.
`PQINDEX_NO_UPDATE=1` silences it.

## Settings

| Variable | Effect |
|---|---|
| `PQINDEX_CATALOG_URL` | Fetch the catalogue from another address (as `--catalog-url` does). |
| `PQINDEX_CACHE_DIR` | Where the saved catalogue lives (default: your platform's cache folder). |
| `PQINDEX_NO_UPDATE` | Set to `1` to silence the new-release notice. |

## Build

```sh
go test ./...
./build.sh            # binaries for macOS, Linux and Windows into dist/, with SHA256SUMS
```

## Licence

MIT. See [LICENSE](LICENSE). The catalogue at pqindex.dev is published separately.
