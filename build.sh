#!/bin/sh
# Compile dans bin/ le serveur pour Linux et l'agent pour Linux et Windows.
set -eu
cd "$(dirname "$0")"
build() { # système, processeur, sortie, programme
  CGO_ENABLED=0 GOOS=$1 GOARCH=$2 go build -trimpath -ldflags "-s -w" -o "$3" "./cmd/$4"
}
targets="linux/amd64 linux/arm64 windows/amd64"
# Les agents d'abord : le serveur les contient tous, pour les proposer au téléchargement.
for t in $targets; do
  os=${t%/*} arch=${t#*/} d=bin/$os-$arch
  mkdir -p "$d"
  build "$os" "$arch" "$d/" certagent
  cp "$d"/certagent* "internal/server/agents/$os-$arch"
done
# Sans signature, les agents se téléchargent mais ne peuvent pas se mettre à jour depuis l'interface.
rm -f internal/server/agents/*.sig
if [ -n "${CERTMANAGER_SIGNING_KEY:-}" ]; then
  go run ./cmd/certsign internal/server/agents
else
  echo "CERTMANAGER_SIGNING_KEY absente : programmes non signés"
fi
for t in $targets; do
  os=${t%/*} arch=${t#*/}
  [ "$os" = linux ] || continue
  for p in certserver certupdater; do
    build "$os" "$arch" "bin/$os-$arch/" "$p"
    rm -f "bin/$os-$arch/$p.sig"
    [ -z "${CERTMANAGER_SIGNING_KEY:-}" ] || go run ./cmd/certsign "$os-$arch" "bin/$os-$arch/$p"
  done
done
(cd bin && find . -type f ! -name SHA256SUMS -exec sha256sum {} + > SHA256SUMS)
