# Contributing

Thanks for helping. pqindex is one Go module with no dependencies outside the standard library; keep it that way unless
there is no other route.

## Before you start

- A bug or a wrong status: open an issue first (the templates ask for what helps). A wrong package or repository status
  in the index is corrected through the compare on pqindex.dev.
- A security problem: do not open an issue; see [SECURITY.md](SECURITY.md).
- A new ecosystem or report: open a feature request so the shape can be agreed before the code.

## Working on it

```sh
git config core.hooksPath .githooks   # once per clone: gofmt, go vet and a secret scan before each commit
go test ./...
./build.sh                            # every release target into dist/
```

CI (`.github/workflows/ci.yml`) runs the same checks plus staticcheck, gosec, govulncheck, gitleaks over the whole
history, a build of every release target, and an 80% coverage floor. Run `go test -cover ./...` before opening a pull
request; a change that adds code adds the tests that cover it.

## Pull requests

- Branch from `main`; one change per pull request.
- Commit messages say what changed and why, in the imperative (`resolve: read Gradle version catalogs`).
- A change to what pqindex reports (a status, the catalog, a flag, the JSON output) gets a CHANGELOG.md entry under
  the next version.
- Nothing new may leave the user's machine without a README "What leaves your machine" update in the same change.

## Releases

Maintainers tag `vX.Y.Z` on `main`; `.github/workflows/release.yml` builds, attests and publishes the release and the
Homebrew cask. The `release` environment holds `HOMEBREW_TAP_TOKEN`; its owner is listed in that environment's
description.
