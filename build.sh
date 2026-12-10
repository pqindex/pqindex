#!/usr/bin/env bash
# Build pqindex for every release target into dist/, with SHA256SUMS.
#   VERSION=0.1.0 ./build.sh
# CATALOG_URL overrides the default catalogue address (https://pqindex.dev/catalog.json).
set -euo pipefail
cd "$(dirname "$0")"
VERSION="${VERSION:-dev}"
ldflags="-s -w -X main.version=${VERSION}"
[[ -n "${CATALOG_URL:-}" ]] && ldflags+=" -X main.defaultCatalogURL=${CATALOG_URL}"
mkdir -p dist
for t in darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 windows/amd64; do
  os="${t%/*}"; arch="${t#*/}"
  name="pqindex-${os}-${arch}"
  [[ "$os" == windows ]] && name+=".exe"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags "$ldflags" -o "dist/$name" .
  echo "built dist/$name"
done
(cd dist && shasum -a 256 pqindex-* > SHA256SUMS)
echo "wrote dist/SHA256SUMS (version ${VERSION})"
