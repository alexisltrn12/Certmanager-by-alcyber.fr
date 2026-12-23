#!/bin/sh
# Compile le serveur et l'agent pour chaque système, dans bin/.
set -eu
cd "$(dirname "$0")"
build() { # système, processeur, sortie, programme
  CGO_ENABLED=0 GOOS=$1 GOARCH=$2 go build -trimpath -ldflags "-s -w" -o "$3" "./cmd/$4"
}
targets="linux/amd64 linux/arm64 windows/amd64"
# Les agents d'abord : chaque serveur les contient tous, pour les proposer au téléchargement.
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
  echo "CERTMANAGER_SIGNING_KEY absente : agents non signés"
fi
for t in $targets; do
  os=${t%/*} arch=${t#*/}
  build "$os" "$arch" "bin/$os-$arch/" certserver
done
(cd bin && find . -type f ! -name SHA256SUMS -exec sha256sum {} + > SHA256SUMS)
