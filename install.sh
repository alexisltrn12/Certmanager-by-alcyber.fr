#!/bin/sh
# Installe Certmanager avec Docker, puis active la mise à jour depuis l'interface (certupdater).
#   curl -fsSL https://github.com/alexisltrn12/Certmanager-by-alcyber.fr/releases/latest/download/install.sh | sh
# Relancée, la commande ne remplace ni les réglages ni les données : elle reprend là où il manque quelque chose.
#
# Elle sait aussi restaurer une sauvegarde sur une machine neuve, ou seulement l'essayer, à part et sans réseau :
#   … | sh -s -- restore
#   … | sh -s -- restore --test
#
# Un serveur installé sans Docker (jusqu'à la 1.24) est reconnu : elle propose de le passer dans Docker, avec ses données.
set -eu
umask 022

IMAGE=ghcr.io/alexisltrn12/certmanager:latest
SOURCE=https://github.com/alexisltrn12/Certmanager-by-alcyber.fr
DIR=/opt/certmanager
UPDATER=/usr/local/bin/certupdater
NATIVE_CONF=/etc/certmanager/server.json
TRIAL_DIR=/opt/certmanager-essai
TRIAL=certmanager-essai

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

prepare() {
  [ "$(id -u)" = 0 ] || stop "lancez cette commande en root : remplacez « sh » par « sudo sh » à la fin."
  case $(uname -s)/$(uname -m) in
    Linux/x86_64|Linux/aarch64) ;;
    *) stop "il faut une machine Linux x86-64 ou ARM64." ;;
  esac
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  trap 'exit 1' HUP INT TERM
}

pull() {
  say "Téléchargement de Certmanager…"
  docker pull --quiet "$IMAGE" >/dev/null || stop "le téléchargement a échoué. Vérifiez l'accès à Internet, puis relancez cette commande."
}

# ---- Restauration ----

restore_usage() {
  say "Usage : install.sh restore [--test] [--from SAUVEGARDE] [--key-file FICHIER] [--port PORT] [--yes]"
  say "  --test      essaie la sauvegarde à part, sans réseau, puis efface tout"
  say "  --from      fichier, dossier, \\\\serveur\\partage\\dossier ou sftp://utilisateur@serveur/dossier"
  say "  --key-file  fichier contenant la clé de restauration ; sinon, elle est demandée"
  say "  --port      port de l'interface pendant l'essai (9443)"
  say "  --yes       ne demande pas de confirmation ; avec --test, efface dès que la copie a démarré"
}

# Lance certserver dans un conteneur jetable, au terminal s'il y en a un.
tool() {
  set -- --rm --pull never --user 0 --read-only --tmpfs /tmp --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE \
    --cap-add FOWNER --security-opt no-new-privileges -e "TZ=${TZ:-Europe/Paris}" "$@"
  if terminal; then docker run -it "$@" </dev/tty; else docker run "$@"; fi
}

# La copie se fait avec le réseau mais sans la clé ; le déchiffrement, avec la clé mais sans le réseau.
fetch_backup() {
  if [ -z "$from" ]; then
    terminal || stop "indiquez la sauvegarde avec --from."
    say "Où est la sauvegarde ?"
    say "  - partage Windows ou Samba : \\\\serveur\\partage\\dossier"
    say "  - autre machine, en SFTP :   sftp://utilisateur@serveur/dossier"
    say "  - sur cette machine :        /root/sauvegarde.tar.gz.age"
    ask "Adresse : "
    from=$answer
  fi
  mkdir "$tmp/out"
  case $from in
    '') stop "aucune adresse donnée." ;;
    '\\'*|//*|[sS][mM][bB]://*|[sS][fF][tT][pP]://*)
      tool -v "$tmp/out:/out" "$IMAGE" fetch --from "$from" --to /out/sauvegarde.age || stop "la sauvegarde n'a pas pu être copiée." ;;
    *)
      [ -e "$from" ] || stop "« $from » n'existe pas sur cette machine."
      # Le nom est gardé : il porte la date.
      real=$(readlink -f "$from")
      tool --network none -v "$tmp/out:/out" --mount "type=bind,source=$real,target=/source/$(basename "$real"),readonly" \
        "$IMAGE" fetch --from "/source/$(basename "$real")" --to /out/sauvegarde.age || stop "la sauvegarde n'a pas pu être lue." ;;
  esac
}

unpack() { # dossier, options de plus
  dest=$1; shift
  if [ -n "$key_file" ]; then
    set -- --mount "type=bind,source=$(readlink -f "$key_file"),target=/cle,readonly" "$IMAGE" restore --key-file /cle "$@"
  else
    set -- "$IMAGE" restore "$@"
  fi
  tool --network none -v "$dest:/restauration" -v "$tmp/out:/out:ro" "$@" --from /out/sauvegarde.age --docker /restauration
}

# Appelée aussi quand la connexion est coupée : rien ici ne dépend du terminal.
trial_erase() {
  trap '' HUP INT TERM
  ids=$(docker ps --all --quiet --filter "label=com.docker.compose.project=$TRIAL") || ids=
  # shellcheck disable=SC2086
  [ -z "$ids" ] || docker rm --force --volumes $ids >/dev/null 2>&1 || true
  nets=$(docker network ls --quiet --filter "label=com.docker.compose.project=$TRIAL") || nets=
  # shellcheck disable=SC2086
  [ -z "$nets" ] || docker network rm $nets >/dev/null 2>&1 || true
  [ -z "$fresh" ] || docker image rm "$IMAGE" >/dev/null 2>&1 || true
  rm -rf "$TRIAL_DIR" "$tmp"
}

# Sur la machine du vrai serveur, l'essai prend l'image en service : en télécharger une changerait sa version au prochain démarrage.
trial_image() {
  id=$(docker ps --quiet --filter "label=org.opencontainers.image.source=$SOURCE" | head -n 1)
  if [ -z "$id" ]; then
    had=$(docker image ls --quiet "$IMAGE")
    pull
    [ -n "$had" ] || fresh=1
    return
  fi
  IMAGE=$(docker inspect --format '{{.Image}}' "$id")
  v=$(docker run --rm --pull never --network none "$IMAGE" version)
  [ "$(printf '%s\n' 1.24.0 "$v" | sort -V | head -n 1)" = 1.24.0 ] ||
    stop "mettez d'abord à jour Certmanager sur cette machine : l'essai demande la version 1.24.0 ou plus récente ($v en service)."
}

restore_trial() {
  fresh=
  if [ -e "$TRIAL_DIR" ]; then
    [ -e "$TRIAL_DIR/.essai" ] || stop "$TRIAL_DIR existe déjà et ne vient pas d'un essai : déplacez-le d'abord."
    [ -z "$(docker ps --quiet --filter "label=com.docker.compose.project=$TRIAL")" ] || [ -n "$yes" ] || {
      terminal || stop "un essai est déjà en cours. Ajoutez --yes pour l'effacer."
      ask "Un essai est déjà en cours sur cette machine. L'effacer et recommencer ? [o/N] "
      case $answer in [OoYy]*) ;; *) stop "rien n'a changé." ;; esac
    }
    keep=$tmp; tmp=$TRIAL_DIR; trial_erase; tmp=$keep
    trap 'exit 1' HUP INT TERM
  fi
  trap trial_erase EXIT
  trial_image
  fetch_backup
  mkdir -p "${TRIAL_DIR%/*}"
  mkdir -m 700 "$TRIAL_DIR"
  : >"$TRIAL_DIR/.essai"
  mkdir "$TRIAL_DIR/serveur"
  unpack "$TRIAL_DIR/serveur" --trial || stop "l'essai n'a pas eu lieu. Rien ne reste sur cette machine."
  rm -rf "$tmp/out"
  # Avec Docker 28 ou plus récent, même cette machine est hors d'atteinte depuis l'essai.
  gateway=isolated
  [ "$(docker version --format '{{.Server.Version}}' | cut -d. -f1)" -ge 28 ] 2>/dev/null || gateway=nat
  export CERTMANAGER_IMAGE="$IMAGE" CERTMANAGER_PORT="$port" CERTMANAGER_GATEWAY="$gateway"
  say "Démarrage de l'essai…"
  (cd "$TRIAL_DIR/serveur" && docker compose --project-name "$TRIAL" --progress quiet up --detach --wait --wait-timeout 180) || {
    docker logs --tail 5 "$TRIAL-certmanager-1" 2>&1 || true
    stop "le serveur restauré n'a pas démarré. Si le port $port est déjà pris, ajoutez par exemple « --port 9444 ». Tout a été effacé."
  }
  say ""
  say "L'ESSAI A RÉUSSI : cette sauvegarde démarre."
  if [ -z "$yes" ] && terminal; then
    ip=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p') || ip=
    say ""
    say "  Pour regarder : https://${ip:-adresse-de-cette-machine}:$port"
    say "  Le navigateur affiche un avertissement : c'est normal."
    say "  Connectez-vous avec « admin » et votre mot de passe habituel (les comptes de l'annuaire ne marchent pas ici)."
    say "  Cette copie n'a pas de réseau : ni e-mail, ni renouvellement, ni sauvegarde. Vos serveurs y sont affichés absents."
    say "  Votre vrai Certmanager n'est pas touché."
    say ""
    ask "Appuyez sur Entrée pour finir l'essai et tout effacer. "
  fi
  trial_erase
  trap - EXIT
  say "Essai terminé. Tout a été effacé de cette machine."
}

restore_real() {
  [ -z "$(docker ps --quiet --filter "label=org.opencontainers.image.source=$SOURCE")" ] ||
    stop "Certmanager fonctionne déjà sur cette machine : rien n'a été touché. Pour seulement essayer la sauvegarde, ajoutez --test."
  [ -z "$(ls -A "$DIR" 2>/dev/null)" ] ||
    stop "$DIR n'est pas vide : rien n'a été touché. Pour restaurer quand même, mettez d'abord ce dossier de côté : mv $DIR $DIR.ancien"
  if [ -z "$yes" ]; then
    terminal || stop "ajoutez --yes pour confirmer que l'ancien serveur est arrêté."
    say "Cette machine va remplacer votre ancien serveur Certmanager. Deux serveurs avec les mêmes données se gêneraient."
    ask "L'ancien serveur est-il arrêté ? [o/N] "
    case $answer in [OoYy]*) ;; *) stop "arrêtez-le d'abord, ou ajoutez --test pour un simple essai. Rien n'a été restauré." ;; esac
  fi
  pull
  fetch_backup
  mkdir -p "$DIR"
  unpack "$DIR" || { rmdir "$DIR" 2>/dev/null || true; stop "la restauration n'a pas eu lieu."; }
  rm -rf "$tmp/out"
  cd "$DIR"
  say "Démarrage…"
  docker compose --progress quiet up --detach --wait --wait-timeout 180 ||
    stop "vos données sont bien restaurées dans $DIR, mais Certmanager n'a pas démarré. Corrigez ce qui est indiqué ci-dessus, puis : cd $DIR && docker compose up -d --wait"
  enable_updates "$IMAGE" || true
  say ""
  say "CERTMANAGER EST RESTAURÉ dans $DIR, et il fonctionne."
  say ""
  say "  - Vos machines le cherchent à la même adresse qu'avant : donnez à cette machine l'adresse IP de l'ancienne,"
  say "    ou changez votre DNS. Elles se reconnectent alors seules."
  say "  - Identifiants, clé de restauration et sauvegarde automatique n'ont pas changé."
}

restore() {
  from= key_file= port=9443 yes= trial=
  while [ $# -gt 0 ]; do
    case $1 in
      --test) trial=1 ;;
      --yes) yes=1 ;;
      --from|--key-file|--port)
        [ $# -ge 2 ] || stop "il manque une valeur après $1."
        case $1 in --from) from=$2 ;; --key-file) key_file=$2 ;; --port) port=$2 ;; esac
        shift ;;
      *) restore_usage; exit 2 ;;
    esac
    shift
  done
  case $port in ''|*[!0-9]*) stop "le port doit être un nombre." ;; esac
  [ -z "$key_file" ] || [ -f "$key_file" ] || stop "« $key_file » n'existe pas sur cette machine."
  prepare
  need_docker
  if [ -n "$trial" ]; then restore_trial; else restore_real; fi
}

# ---- Serveur installé sans Docker, possible jusqu'à la 1.24 ----

native_installed() {
  [ -f "$NATIVE_CONF" ] && command -v systemctl >/dev/null 2>&1 &&
    { systemctl is-active --quiet certserver || systemctl is-enabled --quiet certserver; } 2>/dev/null
}

# Sans réseau : ces programmes ne font que lire l'ancienne installation et écrire la nouvelle.
native_tool() { docker run --rm --pull never --network none --user 0 --read-only --tmpfs /tmp --cap-drop ALL --cap-add CHOWN \
  --cap-add DAC_OVERRIDE --cap-add FOWNER --security-opt no-new-privileges -v "$NATIVE_CONF:/ancien/server.json:ro" "$@"; }

# Appelée si quelque chose échoue après l'arrêt de l'ancien serveur, connexion coupée comprise.
native_back() {
  trap '' HUP INT TERM
  trap - EXIT
  say ""
  say "Retour à l'ancien serveur…"
  (cd "$DIR" && [ -f compose.yaml ] && { docker compose logs --no-log-prefix --tail 5; docker compose down; }) 2>&1 || true
  cd /
  rm -rf "$DIR" "$tmp"
  systemctl enable --now certserver || say "ATTENTION : l'ancien serveur ne redémarre pas. Voir : journalctl -u certserver"
  printf '\nErreur : le passage à Docker a échoué. Vos données n'"'"'ont pas changé et l'"'"'ancien serveur est relancé.\n' >&2
  exit 1
}

migrate_native() {
  [ -z "$(ls -A "$DIR" 2>/dev/null)" ] ||
    stop "$DIR n'est pas vide, et un serveur Certmanager est aussi installé sans Docker : rien n'a été touché. Mettez d'abord ce dossier de côté : mv $DIR $DIR.ancien"
  ! systemctl cat certserver 2>/dev/null | grep -qE '^(EnvironmentFile=|Environment=.*CERTMANAGER_)' ||
    stop "le service certserver reçoit des variables d'environnement, à reprendre à la main. Rien n'a été touché. Voir $SOURCE#serveur-installé-sans-docker"
  if [ -z "$yes" ]; then
    terminal || stop "Certmanager est installé ici sans Docker, ce qui n'existe plus depuis la 1.25. Pour le passer dans Docker, relancez la commande en ajoutant : -s -- --yes"
    say "Certmanager est installé ici sans Docker, ce qui n'existe plus depuis la version 1.25."
    say "Cette commande peut le passer dans Docker, dans la dernière version, avec ses données et ses réglages."
    say "Certmanager s'arrête environ une minute ; vos sites continuent de fonctionner. En cas d'échec, l'ancien serveur est relancé."
    ask "Continuer ? [O/n] "
    case $answer in ''|[OoYy]*) ;; *) stop "rien n'a changé." ;; esac
  fi
  pull
  data=$(native_tool "$IMAGE" migrate --config /ancien/server.json) ||
    stop "le passage à Docker ne peut pas se faire tout seul. Rien n'a été touché. Voir $SOURCE#serveur-installé-sans-docker"
  [ -f "$data/master.key" ] || stop "$data/master.key est introuvable. Rien n'a été touché."
  parent=${DIR%/*}
  mkdir -p "$parent"
  [ "$(df -Pk "$parent" | awk 'NR == 2 { print $4 }')" -gt "$(($(du -sk "$data" | cut -f1) * 2 + 102400))" ] ||
    stop "il n'y a pas assez de place dans $parent pour copier les données. Rien n'a été touché."
  zone=$(readlink -f /etc/localtime 2>/dev/null | sed -n 's|.*/zoneinfo/||p') || zone=

  say "Arrêt de l'ancien serveur et copie de ses données…"
  trap native_back EXIT
  systemctl disable --now certserver
  mkdir -p "$DIR"
  chmod 700 "$DIR"
  native_tool -e "TZ=$zone" -v "$data:/ancien/data:ro" -v "$DIR:/nouveau" "$IMAGE" migrate --config /ancien/server.json --data /ancien/data --docker /nouveau
  cd "$DIR"
  say "Démarrage…"
  docker compose --progress quiet up --detach --wait --wait-timeout 180
  trap 'rm -rf "$tmp"' EXIT
  enable_updates "$IMAGE" || true
  say ""
  say "CERTMANAGER EST PASSÉ DANS DOCKER, dans $DIR, et il fonctionne."
  say ""
  say "  - Adresse, identifiants et réglages n'ont pas changé. Vos machines se reconnectent seules."
  say "  - L'ancien dossier $data n'a pas été modifié. Il contient vos clés : quand tout va bien, effacez-le avec"
  say "      rm -rf $data /usr/local/bin/certserver /etc/systemd/system/certserver.service"
}

main() {
  yes=
  case ${1:-} in
    '') ;;
    --yes) yes=1 ;;
    restore) shift; restore "$@"; return ;;
    *) restore_usage; exit 2 ;;
  esac
  prepare
  need_docker

  running=$(docker ps --quiet --filter "label=org.opencontainers.image.source=$SOURCE")
  if [ -n "$running" ]; then
    say "Certmanager fonctionne déjà sur cette machine : ses réglages et ses données ne changent pas."
    [ "$(printf '%s\n' "$running" | wc -l)" = 1 ] || stop "plusieurs conteneurs Certmanager fonctionnent. Voir $SOURCE#activer-le-bouton"
    enable_updates "$(docker inspect --format '{{.Image}}' "$running")" || stop "il faut Certmanager 1.22.0 ou plus récent. Voir $SOURCE#à-la-main"
    return
  fi

  if native_installed; then migrate_native; return; fi

  if ! grep -qs '^CERTMANAGER_HOSTNAMES=.' "$DIR/.env"; then choose_hostname; else names=; fi
  pull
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
  say "  1. Lisez le mot de passe de départ (tiré au hasard) avec :"
  say "       cd $DIR && docker compose exec certmanager cat /data/initial-password.txt"
  say "  2. Ouvrez https://${names%%,*}:8443"
  say "     Le navigateur affiche un avertissement : c'est normal la première fois."
  say "  3. Connectez-vous avec « admin » et ce mot de passe, puis changez-le tout de suite."
}

# Sur la dernière ligne : un téléchargement coupé en route ne lance rien.
main "$@" </dev/null
