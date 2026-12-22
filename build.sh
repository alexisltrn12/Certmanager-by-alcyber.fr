#!/bin/sh
# Compile le serveur et l'agent pour chaque système, dans bin/.
set -eu
cd "$(dirname "$0")"
for t in linux/amd64 linux/arm64 windows/amd64; do
  os=${t%/*} arch=${t#*/}
  mkdir -p "bin/$os-$arch"
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w" -o "bin/$os-$arch/" ./cmd/...
done
(cd bin && find . -type f ! -name SHA256SUMS -exec sha256sum {} + > SHA256SUMS)
