# Security

## Reporting a vulnerability

Please report security problems privately, not in a public issue:

- email **hello@pqindex.dev** with "security" in the subject, or
- use **Report a vulnerability** on the repository's Security tab.

Include what you found, how to reproduce it, and the version (`pqindex version`) or commit. You'll get a reply within
a few days. Once a fix is released, the advisory credits you unless you'd rather not be named.

## What counts

- The scanner: anything that runs code from a scanned repository, writes outside `--out`, sends something the README
  says stays on your machine (code, file paths, private package names, a private repo's URL), or can be crashed or
  hung by a hostile repository.
- The compare service at pqindex.dev/api/compare.

A wrong package or repo status is not a security problem: open an issue, or say so in the compare, so the index
can be corrected.

## Supported versions

Fixes go into the latest release only. The scanner never updates itself; a compare answer tells you when a newer
release exists.
