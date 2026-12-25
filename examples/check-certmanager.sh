#!/bin/sh
# Sonde pour Nagios, Icinga ou Centreon : lit l'état de Certmanager et sort avec 0 (OK), 1 (WARNING), 2 (CRITICAL) ou 3 (UNKNOWN).
#
#   check-certmanager.sh https://certmanager.exemple.fr /etc/centreon/certmanager.key [jours]
#
# Le fichier contient une clé « État seulement », lisible par le seul compte de la supervision : la clé
# n'apparaît donc pas dans la liste des processus. Nécessite curl. Autorité interne : variable CURL_CA_BUNDLE.
set -u
[ $# -ge 2 ] || { echo "UNKNOWN - usage : $0 <adresse> <fichier de la clé> [jours]"; exit 3; }
key=$(tr -d ' \r\n' < "$2") || { echo "UNKNOWN - clé illisible : $2"; exit 3; }
out=$(printf 'header = "Authorization: Bearer %s"\n' "$key" |
  curl -sS -m 10 -K - -w '\n%{http_code}' "${1%/}/api/v1/status?days=${3:-30}" 2>&1) || { echo "CRITICAL - Certmanager ne répond pas : $(echo "$out" | head -n 1)"; exit 2; }
http=$(echo "$out" | tail -n 1)
[ "$http" = 200 ] || { echo "UNKNOWN - réponse $http : $(echo "$out" | head -n 1)"; exit 3; }

num() { echo "$out" | sed -n "s/.*\"$1\":{[^}]*\"$2\":\([0-9]*\).*/\1/p"; }
code=$(echo "$out" | sed -n 's/.*"status_code":\([0-2]\).*/\1/p')
problems=$(echo "$out" | sed -n 's/.*"problems":\[\([^]]*\)\].*/\1/p' | tr -d '"')
case $code in
  0) label=OK ;; 1) label=WARNING ;; 2) label=CRITICAL ;;
  *) echo "UNKNOWN - réponse inattendue"; exit 3 ;;
esac
echo "$label - ${problems:-tout va bien} | expiring=$(num certificates expiring) expired=$(num certificates expired) failed=$(num certificates failed) offline=$(num servers offline) installs_failed=$(num installations failed)"
exit "$code"
