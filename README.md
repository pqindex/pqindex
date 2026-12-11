# pqindex

`pqindex` scans a repository for dependencies that rely on quantum-vulnerable public-key crypto: RSA, elliptic
curves and Diffie-Hellman. It reads your manifests and lockfiles and your own code, checks runtimes and their TLS
settings locally, and, if you choose, compares the public package list with [pqindex.dev](https://pqindex.dev) to
tell you which packages are post-quantum ready, which can be with a setting or an upgrade, and which can't yet.

It's a planning tool, not an alarm. Most of what it finds is ordinary migration work: knowing where classical
crypto sits in your supply chain is the first step.

## Install

With Homebrew (macOS, Linux):

```sh
brew install pqindex/tap/pqindex
```

From a release (macOS, Linux, Windows): download the archive for your platform from
[Releases](https://github.com/pqindex/pqindex/releases) and check it against `SHA256SUMS`. Each file also has
build provenance: `gh attestation verify <file> --repo pqindex/pqindex`.

With Go 1.26 or later:

```sh
go install github.com/pqindex/pqindex@latest
```

`go install` puts it in `~/go/bin` (or `$GOBIN`); add that folder to your `PATH` if `pqindex` isn't found.

pqindex never updates itself. When a newer release is out, a scan that compares with pqindex.dev ends with one line saying so.

## Use

```sh
pqindex scan                 # the repository in this folder
pqindex scan path/to/repo
pqindex scan github.com/owner/repo   # clone the latest commit to a temp folder, scan, delete it
pqindex scan --compare       # compare without being asked
pqindex scan --offline       # no network at all
pqindex help                 # every flag
```

A repo address is cloned (latest commit only) into a temporary folder with your own git, scanned, and deleted;
the two files go to the current folder. Private repos work wherever your git can reach them.

It writes two files:

- `pq-report.json`: everything it found. It stays on your machine.
- `pq-public.json`: public packages only, with no file paths. This is what a compare sends.

After the scan it asks: **Compare the public package list with pqindex.dev?** Answer yes, or pass `--compare`, to see
each package's status. Without a terminal to ask on, it compares only with `--compare`.

Then it prints a summary laid out like a repo's summary page on pqindex.dev: **are we affected?** (what ships with
classical public-key crypto, which half, and the next step for each), **what did we verify?**, **what should we do
now?** and **when will it be complete?**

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

- **A compare, only when you choose one.** It sends what `pq-public.json` holds: public package names and versions,
  and counts of what the scan read. No code, no file paths, no private packages, no repo name. If the repo is public
  (anyone can read it without signing in), its URL goes too, so the index can scan it; a private repo's never does.
  pqindex.dev keeps compared lists to find packages and repos it doesn't cover yet, and doesn't keep your IP address.
- **Package names, only to fill in missing dependency trees.** When a manifest has no lockfile, the scanner asks
  the public registries (npm, PyPI, Maven Central, nuget.org, crates.io, Packagist, pub.dev) what the runtimes and
  packages it knows depend on. Any other dependency, which may be your company's own, is never sent unless you add
  `--resolve`. Packages marked private (`--private '@acme/*'`, or from a private registry) are never sent.
  `--no-resolve` turns this off.
- **Nothing about your code**, ever. `--offline` sends nothing at all.

The scanner never updates itself. When a compare answer names a newer release, it ends with a one-line notice.
`PQINDEX_NO_UPDATE=1` silences it.

## Settings

| Variable | Effect |
|---|---|
| `PQINDEX_COMPARE_URL` | Compare with another address (a local copy of the index, for example). |
| `PQINDEX_CACHE_DIR` | Where registry lookups are cached (default: your platform's cache folder). |
| `PQINDEX_NO_UPDATE` | Set to `1` to silence the new-release notice. |

## Build

```sh
go test ./...
./build.sh            # binaries for macOS, Linux and Windows into dist/, with SHA256SUMS
```

Contributing: see [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

MIT. See [LICENSE](LICENSE). The index at pqindex.dev is a separate service.
