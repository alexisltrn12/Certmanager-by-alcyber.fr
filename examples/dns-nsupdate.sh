#!/bin/sh
# Validation DNS (dns-01) avec un serveur DNS qui accepte nsupdate (BIND, PowerDNS…).
# Appelé avec : present|cleanup <nom complet> <valeur>
#
# server.json, dans la source ACME :
#   "challenge": "dns-01", "dns_hook": ["/etc/certmanager/dns-nsupdate.sh"], "dns_wait_seconds": 30
set -eu
SERVER=ns1.exemple.fr
KEYFILE=/etc/certmanager/tsig.key

case "$1" in
  present) cmd="update add $2. 60 TXT \"$3\"" ;;
  cleanup) cmd="update delete $2. TXT \"$3\"" ;;
  *) echo "action inconnue : $1" >&2; exit 2 ;;
esac
printf 'server %s\n%s\nsend\n' "$SERVER" "$cmd" | nsupdate -k "$KEYFILE"
