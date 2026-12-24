#!/bin/sh
# Rassemble dans un dossier les licences des bibliothèques et de la police.
set -eu
cd "$(dirname "$0")"
mkdir -p "$1"
list() { # système, programmes
  os=$1; shift
  GOOS=$os go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Dir}}{{end}}{{end}}' "$@"
}
{ list linux ./cmd/certserver ./cmd/certagent ./cmd/certupdater; list windows ./cmd/certagent; } | sort -u |
while read -r mod dir; do
  for f in "$dir"/LICENSE* "$dir"/COPYING*; do
    [ -f "$f" ] || continue
    cat "$f"
  done > "$1/$(echo "$mod" | tr / -).txt"
  [ -s "$1/$(echo "$mod" | tr / -).txt" ] || { echo "licence introuvable : $mod" >&2; exit 1; }
done
cp internal/server/web/font-LICENSE.txt "$1/police.txt"
