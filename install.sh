#!/bin/sh
# Installe Certmanager avec Docker, puis active la mise à jour depuis l'interface (certupdater).
#   curl -fsSL https://github.com/alexisltrn12/Certmanager-by-alcyber.fr/releases/latest/download/install.sh | sh
# Relancée, la commande ne remplace ni les réglages ni les données : elle reprend là où il manque quelque chose.
set -eu
umask 022

IMAGE=ghcr.io/alexisltrn12/certmanager:latest
SOURCE=https://github.com/alexisltrn12/Certmanager-by-alcyber.fr
DIR=/opt/certmanager
UPDATER=/usr/local/bin/certupdater

say() { printf '%s\n' "$*"; }
stop() { printf '\nErreur : %s\n' "$*" >&2; exit 1; }
terminal() { (: </dev/tty) 2>/dev/null; }
# La commande arrive par l'entrée standard : les réponses se lisent donc sur le terminal.
ask() { printf '%s' "$1" >/dev/tty; IFS= read -r answer </dev/tty || answer=; }
from_image() { docker run --rm --pull never --network none --entrypoint cat "$1" "$2"; }

need_docker() {
  if ! command -v docker >/dev/null 2>&1; then
    terminal || stop "Docker n'est pas installé. Installez-le (https://docs.docker.com/engine/install/), puis relancez cette commande."
    ask "Docker n'est pas installé. L'installer maintenant, avec le script officiel de Docker (get.docker.com) ? [O/n] "
    case $answer in ''|[OoYy]*) ;; *) stop "Docker est nécessaire. Rien n'a été installé." ;; esac
    if command -v curl >/dev/null 2>&1; then curl -fsSL https://get.docker.com -o "$tmp/docker.sh"
    else wget -qO "$tmp/docker.sh" https://get.docker.com; fi || stop "le script de Docker n'a pas pu être téléchargé."
    sh "$tmp/docker.sh" || stop "l'installation de Docker a échoué. Voir https://docs.docker.com/engine/install/"
  fi
  docker info >/dev/null 2>&1 || stop "Docker est installé mais ne répond pas. Démarrez-le (« systemctl start docker »), puis relancez cette commande."
  docker compose version >/dev/null 2>&1 || stop "il manque Docker Compose. Voir https://docs.docker.com/compose/install/linux/"
}

# Le nom entre dans le certificat du serveur : les agents s'y connectent.
choose_hostname() {
  names=${CERTMANAGER_HOSTNAMES:-}
  if [ -z "$names" ]; then
    ip=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')
    [ -n "$ip" ] || ip=$(hostname -I 2>/dev/null | cut -d' ' -f1) || ip=
    if terminal; then
      say "Quel nom ou quelle adresse IP vos machines utiliseront-elles pour joindre ce serveur ?"
      ask "Par exemple certs.exemple.fr${ip:+. Entrée pour garder $ip} : "
      names=$answer
    fi
    names=${names:-$ip}
  fi
  names=$(printf %s "$names" | tr -d ' ')
  case $names in
    '') stop "indiquez le nom ou l'adresse IP de ce serveur." ;;
    *[!A-Za-z0-9.,-]*) stop "« $names » n'est pas un nom ni une adresse IP. N'écrivez ni « https:// » ni port." ;;
  esac
}

# Un échec ici n'empêche pas Certmanager de fonctionner.
enable_updates() {
  if [ ! -d /run/systemd/system ]; then
    say "Cette machine n'utilise pas systemd : les mises à jour se feront à la main."
  elif from_image "$1" "$UPDATER" >"$UPDATER.new" && chmod 755 "$UPDATER.new" && mv "$UPDATER.new" "$UPDATER" && "$UPDATER" install; then
    return 0
  else
    rm -f "$UPDATER.new"
    say "Le bouton de mise à jour n'a pas pu être activé. Certmanager fonctionne quand même."
    say "Pour réessayer, relancez cette commande."
  fi
  return 1
}

main() {
  [ "$(id -u)" = 0 ] || stop "lancez cette commande en root : remplacez « sh » par « sudo sh » à la fin."
  case $(uname -s)/$(uname -m) in
    Linux/x86_64|Linux/aarch64) ;;
    *) stop "il faut une machine Linux x86-64 ou ARM64." ;;
  esac
  if systemctl is-active --quiet certserver 2>/dev/null; then
    stop "Certmanager fonctionne déjà sur cette machine, sans Docker. Voir $SOURCE#mettre-à-jour-le-serveur"
  fi
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  need_docker

  running=$(docker ps --quiet --filter "label=org.opencontainers.image.source=$SOURCE")
  if [ -n "$running" ]; then
    say "Certmanager fonctionne déjà sur cette machine : ses réglages et ses données ne changent pas."
    [ "$(printf '%s\n' "$running" | wc -l)" = 1 ] || stop "plusieurs conteneurs Certmanager fonctionnent. Voir $SOURCE#activer-le-bouton"
    enable_updates "$(docker inspect --format '{{.Image}}' "$running")" || stop "il faut Certmanager 1.22.0 ou plus récent. Voir $SOURCE#à-la-main"
    return
  fi

  if ! grep -qs '^CERTMANAGER_HOSTNAMES=.' "$DIR/.env"; then choose_hostname; else names=; fi
  say "Téléchargement de Certmanager…"
  docker pull --quiet "$IMAGE" >/dev/null || stop "le téléchargement a échoué. Vérifiez l'accès à Internet, puis relancez cette commande."
  mkdir -p "$DIR"
  cd "$DIR"
  if [ ! -e compose.yaml ]; then
    from_image "$IMAGE" /usr/share/certmanager/compose.yaml >"$tmp/compose.yaml" || stop "compose.yaml est introuvable dans l'image."
    cp "$tmp/compose.yaml" compose.yaml
  fi
  if [ -n "$names" ]; then
    [ ! -s .env ] || echo >>.env # une dernière ligne sans retour resterait collée à la nôtre
    (umask 077; printf 'CERTMANAGER_HOSTNAMES=%s\n' "$names" >>.env)
  fi
  say "Démarrage…"
  docker compose --progress quiet up --detach --wait --wait-timeout 180 ||
    stop "Certmanager n'a pas démarré. Si le port 8443 est déjà pris, libérez-le, puis relancez cette commande. Détails : cd $DIR && docker compose logs"
  enable_updates "$IMAGE" || true

  names=$(sed -n 's/^CERTMANAGER_HOSTNAMES=//p' .env | tail -n 1)
  say ""
  say "Certmanager est installé dans $DIR."
  say ""
  say "  1. Ouvrez https://${names%%,*}:8443"
  say "     Le navigateur affiche un avertissement : c'est normal la première fois."
  say "  2. Connectez-vous avec « admin » et « certmanager »."
  say "  3. Choisissez tout de suite votre mot de passe : celui de départ est public."
}

# Sur la dernière ligne : un téléchargement coupé en route ne lance rien.
main "$@" </dev/null
