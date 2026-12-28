<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-sombre.svg">
    <img src="docs/logo-clair.svg" alt="Certmanager by alcyber.fr" width="420">
  </picture>
</h1>

Un serveur central, dans Docker, gère vos certificats TLS. Un agent, installé directement sur chaque machine Windows ou Linux, les installe et les remplace.

*Self-hosted TLS certificate manager: a central server (Docker) plus Windows/Linux agents. The interface is available in English, French, Spanish, Italian, Portuguese and German; the documentation is in French.*

```
 Sources                    certserver                       certagent
 ACME, CA interne, script → inventaire, renouvellement,  ←   demande ses certificats toutes les 60 s,
 fichiers PFX/PEM, CSR      alertes, interface web           installe, recharge, vérifie, revient en arrière
```

L'agent appelle le serveur en HTTPS. Aucun port n'est à ouvrir sur les machines gérées.

> **Projet jeune, sans audit de sécurité externe.** Essayez-le d'abord sur une machine de test, gardez l'interface sur
> votre réseau interne et lisez « Ce qui a été testé » avant de l'utiliser en production.

## 1. Installer le serveur

Le serveur s'installe avec Docker, sur une machine Linux. En root :

```sh
curl -fsSL https://github.com/alexisltrn12/Certmanager-by-alcyber.fr/releases/latest/download/install.sh | sh
```

Si vous n'êtes pas root, terminez la commande par `| sudo sh`. Si `curl` manque : `apt install curl`.

La commande demande le nom ou l'adresse IP du serveur, puis fait tout : elle installe Certmanager avec Docker dans
`/opt/certmanager`, le démarre et active le [bouton de mise à jour](#mettre-à-jour-le-serveur). S'il manque Docker, elle
propose de l'installer. Vous pouvez [la lire](install.sh) avant de la lancer. La relancer ne change ni vos réglages, ni
vos données. Pour qu'elle ne pose pas de question, donnez le nom d'avance : `| CERTMANAGER_HOSTNAMES=certs.exemple.fr sh`.

Le mot de passe de départ est tiré au hasard (depuis la 2.0). Pour le lire, toujours en root :

```sh
cd /opt/certmanager && docker compose exec certmanager cat /data/initial-password.txt
```

Ouvrez ensuite `https://votre-serveur:8443` et connectez-vous avec l'identifiant `admin` et ce mot de passe. Certmanager vous
demande aussitôt d'en choisir un autre, avec la [durée de son autorité interne](#remplacement-de-lautorité-interne), puis
d'activer la [double authentification](#double-authentification-totp) : gardez votre téléphone à portée de main. Rien n'est
accessible avant.

Le navigateur signale une autorité
inconnue : c'est normal, le serveur a créé la sienne. Pour l'éviter, donnez un vrai nom à l'interface, comme expliqué
dans « [Ouvrir l'interface sans alerte](#ouvrir-linterface-sans-alerte-du-navigateur) ».

### Installer étape par étape

Sans la commande unique, il faut Docker avec Compose. Dans un dossier vide, placez [`compose.yaml`](compose.yaml), puis :

```sh
echo "CERTMANAGER_HOSTNAMES=certs.exemple.fr" > .env     # le nom ou l'IP que les agents utiliseront
docker compose up -d
```

Lisez le mot de passe de départ avec `docker compose exec certmanager cat /data/initial-password.txt`, ouvrez
`https://votre-serveur:8443` et connectez-vous avec `admin`, puis suivez les étapes du début de la partie 1. Pour le bouton de mise à jour, voir « [Activer le bouton](#activer-le-bouton) ».

| Variable | Usage |
|---|---|
| `CERTMANAGER_HOSTNAMES` | obligatoire ; plusieurs noms séparés par des virgules |
| `CERTMANAGER_PUBLIC_URL` | adresse à donner aux agents, si elle n'est pas `https://nom:8443` |
| `CERTMANAGER_TRUSTED_PROXIES` | voir « Derrière Nginx ou un autre proxy » |
| `CERTMANAGER_MASTER_KEY` | clé maîtresse, si vous ne la voulez pas dans le volume (32 octets en base64) |
| `CERTMANAGER_CHECK_UPDATES` | `false` pour ne pas chercher les nouvelles versions sur GitHub |
| `TZ` | fuseau horaire, `Europe/Paris` par défaut |

`compose.yaml` ne transmet que la première et la dernière : ajoutez les autres sous `environment`. Ces variables passent
avant `server.json`. Pour les autres réglages, montez votre propre `server.json` comme indiqué dans `compose.yaml`, avec
`"data_dir": "/data"` ([exemple](examples/server.json)). Pour `http-01`, ajoutez-y `"http01_listen": ":80"` et publiez le port 80.

- **Mettre à jour** : [depuis l'interface](#mettre-à-jour-le-serveur), ou `docker compose pull && docker compose up -d --wait`.
- **Sauvegarder** : réglez la [sauvegarde automatique](#sauvegarde-automatique-et-restauration). Pour une copie à la main :
  `docker compose stop`, puis
  `docker compose run --rm --no-deps --user 0 --cap-add DAC_OVERRIDE --entrypoint tar certmanager -C /data -cz . > sauvegarde.tar.gz`,
  puis `docker compose start`. Ce fichier contient aussi la clé maîtresse : protégez-le.
- **Mot de passe perdu** : voir [Mot de passe ou double authentification perdus](#mot-de-passe-ou-double-authentification-perdus).
- `docker compose down -v` efface le volume, donc toutes vos clés.

### Ouvrir l'interface sans alerte du navigateur

Certmanager peut utiliser l'un de ses propres certificats. Aucun Nginx n'est nécessaire.

1. Dans votre DNS, faites mener un nom, comme `certmanager.exemple.fr`, à ce serveur.
2. Ajoutez une [source de certificats](#sources-de-certificats), par exemple Let's Encrypt avec votre compte Cloudflare, OVHcloud, Gandi ou IONOS.
3. Dans « Réglages », onglet « Général », « Adresse de l'interface », indiquez ce nom et choisissez le certificat. Gardez le port 8443.

L'adresse devient `https://certmanager.exemple.fr:8443`, et chaque renouvellement est pris en compte sans redémarrage. Les
agents gardent leur adresse et le certificat interne, même s'ils utilisent le même nom.

**Sans numéro de port**, il faut ouvrir le port 443. Il doit être libre : si Nginx l'occupe déjà, gardez 8443 ou suivez
« [Derrière Nginx](#derrière-nginx-ou-un-autre-proxy) ».

Retirez le `#` devant `"443:8443"` et `"80:8443"` dans `compose.yaml`, puis lancez `docker compose up -d`. Indiquez ensuite 443 comme port de l'adresse. Le port 8443 reste nécessaire aux agents.

Une adresse tapée en `http://` est renvoyée vers `https://`, sur tous ces ports. Avant de retirer cette adresse, vérifiez que
vous pouvez ouvrir Certmanager par son adresse IP : un navigateur qui a connu le vrai certificat refuse ensuite l'autre, sans
possibilité de continuer. Revenir à une version antérieure à la 1.19 efface ce réglage.

## 2. Relier une machine

Dans « Serveurs », cliquez sur « Ajouter un serveur », choisissez le système de la machine et collez-y la commande
affichée. Elle récupère l'agent, le relie et l'installe. Son code sert une fois et expire après une heure.

L'agent peut venir de trois endroits :

- **ce serveur** : il contient les agents Linux (x86-64, ARM64) et Windows. La machine n'a pas besoin d'Internet, et la
  commande vérifie l'empreinte du fichier avant de le lancer ;
- **GitHub** : l'archive de la même version ;
- **un fichier que vous avez déjà**, par exemple pris avec le bouton « Télécharger l'agent ».

Une machine retirée dans « Serveurs » se relie avec une nouvelle commande, sans rien de plus : ses réglages locaux sont gardés. Si
son accès est encore valable, ou si son serveur ne répond pas, l'agent ne change rien et explique pourquoi ; `--force`, après
`enroll`, passe outre.

Le fichier de l'agent se télécharge sans connexion, à l'adresse `/agent/v1/download/…` : il ne contient aucun secret.

### Relier une machine hors de votre réseau

Le port 8443 sert à la fois aux agents et à votre page de connexion : ne l'ouvrez jamais à Internet. Depuis la 1.26, un second
port, le 8444, ne répond qu'aux agents. Il est fermé tant que vous ne l'avez pas réglé, et la machine extérieure n'a pas
besoin d'une adresse IP fixe.

1. Dans « Réglages », onglet « Général », « Machines extérieures », indiquez le nom public du serveur, comme `agents.exemple.fr`, et le port ouvert
   sur votre pare-feu (8444 en général).
2. Dans `compose.yaml`, sous `ports`, retirez le `#` devant `"8444:8444"` ou ajoutez la ligne affichée dans l'interface, puis
   lancez `docker compose up -d --wait`. Le premier nombre est le port ouvert sur la machine, le second reste 8444 : pour le port
   8445, écrivez `"8445:8444"`. Avec `network_mode: host`, il n'y a rien à ajouter.
3. Dans votre DNS public, faites mener ce nom à votre adresse IP publique. Avec Cloudflare, laissez le nuage **gris** (« DNS only »).
4. Sur votre box ou votre pare-feu, redirigez ce port vers le serveur, sur le port ouvert à l'étape 2. **Jamais vers le 8443.**
5. Vérifiez depuis un téléphone, sans Wi-Fi ni VPN : `https://agents.exemple.fr:8444` doit seulement répondre `404 page not found`.
6. Dans « Serveurs », « Ajouter un serveur », choisissez « Hors de votre réseau » et collez la commande sur la machine.

Depuis la 1.39, « Réglages » indique si ce port est vraiment ouvert sur la machine. S'il y reste fermé un quart d'heure, une ligne
du journal et une notification donnent la ligne à ajouter. Pour le savoir, le serveur s'appelle lui-même par ses noms
(`CERTMANAGER_HOSTNAMES`), à leur adresse privée seulement ; si un pare-feu l'en empêche, il affiche « À vérifier ».

Ce qu'un inconnu trouve sur ce port :

- aucune page, ni connexion, ni accès pour une IA : seulement les adresses des agents ;
- le programme de l'agent n'est donné qu'avec une commande d'ajout encore valable, ou à un agent déjà relié ;
- 20 demandes d'ajout refusées par quart d'heure et par adresse, 50 connexions en même temps par adresse et 2000 en tout. Un agent
  déjà relié n'est pas bloqué par les demandes refusées d'un autre ;
- le certificat présenté ne contient que le nom public, pas vos noms ni vos adresses internes. Il vient de l'autorité interne, dont
  le nom contient « Certmanager » : on peut donc reconnaître le programme.

N'y placez pas de proxy HTTP : l'agent refuse tout autre certificat que celui du serveur. Une machine qui change d'adresse IP est
signalée à chaque nouvelle adresse, voir « [Adresse des agents](#adresse-des-agents) ».

**Les machines internes peuvent aussi passer par ce port**, si le nom public mène au serveur depuis votre réseau, sur le même numéro
de port. Celles qui utilisent le 8443 continuent sans rien changer. Pour faire passer une machine déjà reliée d'une adresse à
l'autre, mettez son agent à jour en 1.26, puis lancez dessus :

```sh
sudo certagent move --server https://agents.exemple.fr:8444
```

Sous Windows, dans PowerShell en administrateur : `& "$env:ProgramFiles\Certmanager\certagent.exe" move --server https://…`.
La nouvelle adresse est essayée d'abord : si elle ne répond pas, ou si ce n'est pas le même serveur, rien n'est changé.

Revenir à une version antérieure à la 1.26 ferme ce port : les machines extérieures ne joignent plus le serveur.

## 3. Installer un certificat

« Déploiements », puis « Installer un certificat ». Ensuite, chaque nouvelle version est installée sans intervention.

| Service | Ce que fait l'agent |
|---|---|
| Nginx, Apache, HAProxy (Linux) | écrit les fichiers, teste la configuration, recharge |
| Fichiers | écrit PEM, fichier combiné ou PKCS#12, puis lance une action locale si vous en choisissez une |
| IIS | importe le certificat et l'associe au site |
| Bureau à distance | importe le certificat et l'applique |
| Magasin Windows | importe le certificat, puis lance une action locale (Exchange, SQL Server…) |

Un certificat expiré n'est jamais installé, ni réinstallé : renouvelez-le d'abord.

Le service doit déjà utiliser les chemins indiqués. Avant d'installer, Certmanager vérifie avec l'agent (1.19.0 ou plus
récent) que le service et le dossier de destination existent. S'il manque quelque chose, il affiche la commande à lancer
sur la machine, et vous pouvez installer quand même. Pour un site Nginx ou Apache
déjà en HTTPS, « [Gérer ce site](#gérer-un-site-déjà-en-service) » fait tout cela pour vous.

Depuis la 2.0, seul un administrateur choisit librement les chemins des fichiers. L'agent (2.0.0) n'écrit que des
certificats et des clés, et refuse d'écraser un fichier qui contient autre chose, comme une configuration ou un script.

Le champ « Contrôle » (par exemple `127.0.0.1:443`) fait vérifier le certificat réellement servi. Depuis l'agent 2.0.0,
l'adresse doit être celle de la machine elle-même. En cas d'échec,
l'agent remet l'ancien et vous alerte, puis réessaie toutes les heures. Ce retour arrière couvre les fichiers et IIS,
pas le Bureau à distance ni les actions locales du magasin Windows.

## SSL Discovery : retrouver les certificats existants

L'onglet « SSL Discovery » liste les certificats déjà présents sur vos serveurs, gérés par Certmanager ou non, avec leur
émetteur, leur expiration et leur emplacement. Rien n'est modifié et aucune clé privée n'est transmise.
« Géré automatiquement par Certmanager » désigne les certificats que le serveur crée et renouvelle seul, pour son interface
et pour le port réservé aux agents : vous n'avez rien à faire.

- **Machines avec un agent (1.2.0 ou plus récent)** : l'agent lit les dossiers habituels, les magasins Windows et les
  ports TLS ouverts, au démarrage, deux fois par jour et sur demande.
- **Machines sans agent** : « Analyser le réseau » interroge les adresses ou les plages que vous indiquez, chaque jour et
  sur demande. N'indiquez que des machines qui vous appartiennent.

Si une alerte est réglée (« Notifications par e-mail »), vous êtes prévenu quand un certificat non géré va expirer, aux
mêmes rappels que les autres. Pour ne pas alerter avant que Certbot ait eu le temps de renouveler, le premier message
attend le dernier quart de la validité : environ 22 jours avant la fin pour un certificat de 90 jours. Les certificats
repérés ensemble arrivent dans un seul message. Ne sont pas signalés : les fichiers déjà remplacés par un certificat plus
récent sur la même machine, les fichiers déjà expirés qu'aucun service ne présente, le certificat que Windows crée seul pour
le Bureau à distance, et les machines sans analyse depuis deux jours.

Pour analyser d'autres dossiers, ajoutez-les dans `discovery_paths` (`agent.json`), puis redémarrez l'agent.

Ne sont pas vus : les fichiers PFX et Java, protégés par un mot de passe, les services qui passent en TLS après un échange
en clair (SMTP avec STARTTLS, PostgreSQL…), sauf le Bureau à distance, et les fichiers à l'intérieur des conteneurs Docker.
Depuis le réseau, un serveur qui héberge plusieurs sites ne montre que son certificat par défaut : indiquez alors chaque
nom de site.

## Gérer un site déjà en service

Pour un site qui a déjà son certificat (Certbot, fichiers copiés à la main…), il n'y a rien à modifier soi-même. L'agent
(1.18.0 ou plus récent, sous Linux) lit la configuration de Nginx ou d'Apache et propose les sites qu'il sait gérer.

1. Dans « SSL Discovery », partie « Sites web », cliquez sur « Gérer ce site ». Seul un administrateur le peut, et jamais une IA.
2. Choisissez un certificat déjà géré qui couvre tous les noms du site, ou demandez-en un nouveau.
3. La fenêtre montre chaque ligne qui va changer. Rien n'est modifié avant « Installer et vérifier ».

L'agent écrit le certificat dans de nouveaux fichiers (`/etc/nginx/ssl` ou `/etc/apache2/ssl`, par exemple), change
seulement les chemins affichés, teste la configuration, la recharge, puis vérifie sur chaque adresse que le site présente le
nouveau certificat et répond toujours. Au moindre problème, il remet les fichiers d'origine, recharge et vérifie de nouveau.
Si le service accepte la configuration mais ne sait pas se servir du certificat, le site peut être coupé deux ou trois
secondes avant ce retour. L'agent ne refait pas d'essai seul. S'il est arrêté au milieu, il annule tout à son redémarrage.

- **Sites partageant un certificat** : ils changent ensemble, et la fenêtre les affiche tous.
- **Configuration modifiée depuis votre accord** : l'agent refuse et demande une nouvelle analyse. Il refuse aussi si des
  modifications attendent un rechargement, pour ne pas les activer à votre place.
- **« Remettre comme avant »**, dans « Déploiements », rend au site son ancien certificat. Le bouton
  disparaît une ou deux minutes après la suppression des anciens fichiers (agent 1.20.0 ou plus récent).
- **Ancien certificat Certbot** : une fois qu'aucun site ne l'utilise, Certmanager affiche la commande pour le supprimer. Il
  ne la lance pas : la suppression est définitive, et un autre programme peut encore s'en servir.

Certmanager ne touche pas à ce qu'il ne sait pas lire avec certitude, et l'écrit à côté du site : Nginx
Proxy Manager, chemins contenant une variable, macros, deux certificats à la fois (RSA et ECDSA), clé et certificat dans le
même fichier, fichiers écrits par Ansible ou Plesk, plusieurs Nginx sur la machine. Pour ceux-là, suivez la partie 3.

Le serveur central ne peut que renvoyer à l'agent la proposition que celui-ci a faite : il n'envoie ni commande, ni
chemin, ni contenu de configuration. `allowed_paths` s'applique aussi à ces changements.

### Dans un conteneur Docker

Depuis la 1.27, « Gérer ce site » marche aussi quand Nginx ou Apache tourne dans un conteneur Docker, lancé avec Compose ou
`docker run`. L'agent reste installé sur la machine, pas dans le conteneur, et doit être en 1.27.0 ou plus récent (1.27.1 conseillée).

La configuration et le dossier du certificat doivent venir de la machine :

```yaml
services:
  web:
    image: nginx
    ports: ["443:443"]
    volumes:
      - ./conf.d:/etc/nginx/conf.d:ro
      - ./certs:/etc/nginx/certs:ro
```

L'agent n'écrit que dans les dossiers que vous autorisez. La première fois, l'interface affiche la commande à lancer sur la
machine, par exemple `sudo certagent allow /opt/web/conf.d /opt/web/certs`. Le nouveau certificat va dans un sous-dossier
`certmanager`, à côté de l'ancien. Il contient une clé privée : ne l'ajoutez pas à un dépôt Git.

L'agent lance `nginx -t` puis `nginx -s reload` dans le conteneur, sans le redémarrer. Il le retrouve par son nom, même
recréé : si vous changez ce nom, retirez le déploiement et gérez le site de nouveau.

| Ce qui est écrit | Quoi faire |
|---|---|
| l'agent n'a pas le droit d'écrire dans ces dossiers | lancez sur la machine la commande affichée, `sudo certagent allow …`, puis attendez une minute |
| … est à l'intérieur du conteneur | montez ce fichier depuis la machine, avec `volumes` : un changement dans le conteneur serait perdu |
| le certificat est monté fichier par fichier | montez le dossier du certificat, pas les fichiers un par un |
| … a été remplacé sur la machine | redémarrez le conteneur : il utilise encore l'ancien fichier |
| … est recréé à partir d'un modèle | la configuration vient d'un fichier `.template` : changez le chemin du certificat dans ce modèle |
| … sert aussi au conteneur … | deux conteneurs partagent cette configuration : changez-la à la main |
| l'image … écrit elle-même sa configuration | Nginx Proxy Manager, nginx-proxy et Mailcow : gérez le certificat dans cet outil, ou installez-le avec le type « Fichiers » là où l'outil lit le sien |

Ne sont pas gérés : Caddy, Traefik, HAProxy, Podman, Docker sans root, Docker Swarm et Kubernetes.

## Let's Encrypt avec votre fournisseur DNS

1. Dans « Réglages », onglet « Certificats », cliquez sur « Ajouter une source » et choisissez là où se règle le DNS de vos domaines. Ce n'est pas
   toujours là où le nom a été acheté.
2. Créez la clé chez ce fournisseur, puis collez-la. Elle est contrôlée puis chiffrée.
3. Dans « Certificats », demandez votre certificat, `*.exemple.fr` compris.

| Fournisseur | Clé à créer | Accès sortant |
|---|---|---|
| Cloudflare | jeton API, modèle « Edit zone DNS », limité aux domaines voulus | `api.cloudflare.com` |
| OVHcloud (comptes européens) | [trois clés, droits déjà remplis](https://api.eu.ovhcloud.com/createToken/?GET=/domain/zone&POST=/domain/zone/*&DELETE=/domain/zone/*), validité « Unlimited » | `api.eu.ovhcloud.com` |
| Gandi (LiveDNS) | jeton d'accès personnel qui peut modifier le DNS de vos domaines | `api.gandi.net` |
| IONOS | [clé API](https://developer.hosting.ionos.com/), sous la forme `préfixe.secret` | `api.hosting.ionos.com` |

- **Gandi** : un jeton expire au bout d'un an au plus. Remplacez-le avant avec « Changer la clé », sinon les
  renouvellements échouent.
- **OVHcloud** : pour limiter les clés à un domaine, remplacez `*` par `exemple.fr/*` dans les droits POST et DELETE.
- Avec plusieurs sources, « Réglages » montre les domaines de chacune, et « Renommer » change son nom : ses certificats
  suivent, sans nouvelle demande.

Le serveur crée l'enregistrement DNS de preuve, obtient le certificat, puis efface l'enregistrement. Il lui faut aussi un
accès sortant vers `acme-v02.api.letsencrypt.org`. Rien n'est à ouvrir depuis Internet. Avec OVHcloud, Gandi et IONOS, il
interroge les serveurs DNS du domaine (port 53) et demande la validation dès que la preuve y est visible, au plus tard après
cinq minutes. Si un pare-feu bloque ce port, il attend deux minutes.

### Une autre autorité (ZeroSSL, DigiCert…)

Dans la même fenêtre, choisissez « Une autre, avec son adresse », puis collez l'adresse ACME et les codes EAB donnés par
votre autorité. Le compte est ouvert tout de suite : une erreur se voit à l'ajout.

L'adresse doit commencer par `https://` et mener à Internet. Une adresse de votre réseau est refusée, pour qu'un compte
administrateur volé ne serve pas à sonder vos machines : une autorité interne comme step-ca se déclare dans `server.json`.
Derrière un proxy sortant, seules les adresses clairement internes sont reconnues : c'est au proxy de bloquer les autres.

## Autorité interne pour vos noms privés

Pour les noms que Let's Encrypt ne peut pas vérifier, comme `srv-dc1.exemple.lan` ou `imprimante.local`, Certmanager signe
lui-même les certificats, puis les installe et les renouvelle comme les autres (depuis la 1.33).

1. « Réglages », onglet « Certificats », « Sources de certificats », puis « Créer une autorité interne ». Indiquez vos domaines internes, la durée
   de l'autorité (1 à 100 ans, 10 par défaut) et celle de ses certificats, en jours.
2. Téléchargez son certificat et installez-le une fois sur vos postes. La fenêtre donne la marche à suivre, par GPO, sur un
   seul Windows ou sous Linux. « Installer sur les postes » la rouvre.
3. Dans « Certificats », demandez un certificat en choisissant cette source.

- **Domaines** : l'autorité ne peut signer que les domaines choisis, leurs sous-domaines et des adresses IP privées. Cette
  limite est écrite dans son certificat, et ce sont les navigateurs qui la font respecter : même avec sa clé, un voleur ne
  peut pas imiter votre banque. Il pourrait en revanche imiter vos sites internes. La liste ne se change plus ensuite.
- **Durées** : 90 jours conviennent aux certificats installés par un agent, 365 à ceux que vous installez à la main. Au-delà de
  825 jours, Safari et les appareils Apple les refusent. « Durée des certificats » change ce réglage pour les suivants, sans rien
  réinstaller sur les postes. Plus l'autorité dure, plus longtemps un voleur de sa clé pourrait s'en servir.
- **Clé** : elle est chiffrée dans la base, comprise dans les sauvegardes, et ne sort jamais par l'interface.
- **Fin** : vous êtes prévenu un an avant, ou au dernier quart si elle dure moins de quatre ans. Créez une autre autorité, installez-la sur vos postes, puis demandez-lui de nouveaux
  certificats. Un certificat n'est jamais signé au-delà de la fin de son autorité.
- **Révocation** : elle ne publie pas de liste, donc un certificat interne ne peut pas être révoqué.
- Elle n'a aucun lien avec [celle des agents](#remplacement-de-lautorité-interne).

Si votre nom interne est un sous-domaine d'un domaine public à vous, Let's Encrypt avec votre fournisseur DNS est plus simple :
rien à installer sur les postes. Revenir à une version antérieure à la 1.33 efface l'autorité et sa clé.

## Sources de certificats

Celles qui ne passent pas par « Ajouter une source » se déclarent dans `issuers` (`server.json`), puis le serveur doit être redémarré.

| `type` | Usage | Réglages |
|---|---|---|
| `acme` | Let's Encrypt, ZeroSSL, step-ca… | `directory`, `email`, `challenge`, `eab_kid`, `eab_hmac`, `ca_file` |
| `local_ca` | [autorité interne](#autorité-interne-pour-vos-noms-privés), créée au besoin, sans limite de domaines | `ca_cert`, `ca_key`, `days` |
| `command` | tout le reste | `command` : reçoit la CSR sur l'entrée standard, écrit le certificat et sa chaîne en PEM |

Sans source, vous pouvez importer un PFX ou un PEM, ou créer une CSR à faire signer.

- **`http-01`** : l'autorité doit joindre `http://domaine/.well-known/acme-challenge/` sur ce serveur. Si le domaine
  pointe ailleurs, redirigez ce chemin vers le port 80 de certserver, ou utilisez `dns-01`.
- **`dns-01`** : nécessaire pour `*.exemple.fr`. Fournissez un script `dns_hook` (voir `examples/dns-nsupdate.sh`).
- **AD CS** : créez une CSR dans Certmanager, faites-la signer par votre autorité, puis collez le certificat reçu. Il n'y a
  pas de renouvellement automatique.
- Commencez par la source d'essai de Let's Encrypt : la vraie limite le nombre de demandes.

Le renouvellement se fait au dernier tiers de la validité, sauf réglage contraire. Après un échec : nouvel essai après
1 h, 2 h, 4 h… puis toutes les 24 h. Si le renouvellement automatique est décoché, relancez la demande vous-même.

**Certificats plus courts de Let's Encrypt** : ils passent de 90 à 64 jours le 10 février 2027, puis à 45 jours le 16 février
2028 ([annonce](https://letsencrypt.org/2025/12/02/from-90-to-45)). Vous n'avez rien à faire : Certmanager suit la durée réelle
de chaque certificat, et les renouvelle donc environ 21 jours, puis 15 jours avant la fin. Si vous avez choisi un délai vous-même,
il est respecté : avec 30 jours, un certificat de 45 jours est renouvelé tous les 15 jours. Remettez `0` pour revenir au dernier
tiers. Un délai qui ferait renouveler plus d'une fois toutes les 36 heures n'est pas appliqué : le dernier tiers le remplace.
Les rappels d'expiration ne partent jamais avant la moitié de la validité : 22 jours avant la fin, au plus tôt, pour un
certificat de 45 jours.

## Notifications par e-mail

« Réglages », onglet « Alertes », puis « Configurer l'e-mail (SMTP) ». Un message de test part d'abord : le réglage n'est enregistré que
s'il est accepté. Le mot de passe est chiffré.

« Choisir les notifications » règle ce qui vous est envoyé, sujet par sujet : renouvellements et installations en échec,
expirations, serveurs muets, [changements d'adresse](#adresse-des-agents), copies d'une machine, sauvegardes, mises à jour
et autres problèmes. Au départ, tous les problèmes sont cochés, et les bonnes nouvelles (renouvelé, installé, mis à jour) ne
le sont pas. Les rappels avant l'expiration se règlent au même endroit. Ce choix vaut aussi pour le webhook, qui ne reçoit
jamais les bonnes nouvelles. Un sujet décoché reste noté dans le journal.

Le nom de l'expéditeur, par exemple « Certmanager EXEMPLE.FR », se règle à côté de son adresse. Certaines messageries
imposent le leur.

« Modèles des e-mails » change l'objet et le texte de chaque notification. Les repères sont remplacés à l'envoi :
`{message}` par ce qui s'est passé, `{lien}` par l'adresse de Certmanager, `{date}` par l'heure d'envoi, et selon la notification
`{certificat}`, `{serveur}`, `{raison}`, `{expiration}`, `{jours}`… La fenêtre propose ceux qui existent et montre un aperçu.
Si un repère n'a pas de valeur pour une alerte, l'objet ou le texte d'origine est envoyé à la place. « Recevoir un exemple »
envoie le résultat avant d'enregistrer. Les e-mails sont en texte simple, et le webhook ne suit pas ces modèles.

Un réglage fait dans l'interface remplace celui de `alerts` dans `server.json`, sauf `webhook_url`, qui reste actif.

## Envoyer le journal vers un SIEM

« Réglages », onglet « Alertes », puis « Relier un SIEM ». Chaque nouvel événement du journal part en syslog : connexions, exports de clés,
changements de réglages, renouvellements, installations, pannes. Un événement d'essai part d'abord : le réglage n'est
enregistré que si l'envoi réussit. L'historique n'est pas envoyé.

| Réglage | Choix |
|---|---|
| Transport | **TLS** (conseillé, le certificat du SIEM est vérifié), TCP ou UDP, tous deux en clair |
| Format | JSON (Wazuh, Elastic, Splunk, Graylog), CEF (Microsoft Sentinel, QRadar, ArcSight) ou texte |
| En-tête (options avancées) | RFC 3164, accepté partout et nécessaire pour Wazuh, ou RFC 5424 |
| Séparation (options avancées) | retour à la ligne, ou longueur en tête si votre récepteur suit strictement la RFC 5425 |

- **SIEM en panne** : les événements attendent dans `audit.log` et partent dans l'ordre dès son retour, même après un
  redémarrage de Certmanager. Au bout de 10 minutes, vous êtes prévenu par e-mail ou webhook si une alerte est réglée.
- **Doublons** : après une coupure, un même événement peut arriver deux fois, avec le même `id` (`externalId` en CEF).
- **Réception** : syslog n'a pas d'accusé. En TCP et TLS, Certmanager attend que le récepteur ferme la connexion après
  avoir tout lu ; la page de réglages indique si le vôtre ne le fait pas. En UDP, un événement perdu n'est pas renvoyé.
- **Désactivation ou changement de SIEM** : l'ancien en est prévenu par un dernier événement, s'il est joignable.
- **`audit.log`** : ne le déplacez pas et ne le videz pas pendant que des événements attendent.
- Le certificat client (TLS mutuel) et l'envoi par HTTP, comme Splunk HEC, ne sont pas pris en charge.

Exemple en JSON :

```json
{"app":"certmanager","at":"2026-12-24T08:12:03.52Z","event":"login.refused","id":"5f0c…","level":"warn","message":"Connexion refusée pour \"alice\" depuis 192.168.1.20","srcip":"192.168.1.20","user":"alice","version":"1.21.0"}
```

Pour vos règles, utilisez `event`, qui ne change pas d'une version à l'autre, plutôt que le texte du message. Les plus utiles :
`login.refused`, `login.success`, `totp.refused`, `totp.disabled`, `totp.reset`, `account.locked`, `password.changed`,
`cert.key_exported`, `cert.revoked`, `settings.web_changed`, `apikey.created`, `agent.token_created`, `agent.added`, `agent.address_changed`, `agent.clone_blocked`, `agent.relinked`, `ca.replaced_stolen`, `ca.replace_failed`, `deploy.created`, `deploy.retried`, `site.manage_requested`, `siem.disabled`, `server.update_requested`, `server.update_failed`, `backup.failed`, `backup.disabled`. La liste
complète est dans [siem_events.go](internal/server/siem_events.go). Selon l'événement s'ajoutent `user`, `srcip`,
`certificate`, `server`, `source`, `role`, `account`, `api_key`, `address`, `previous` et `reason`.

Revenir à une version antérieure à la 1.16 efface ce réglage.

## Sauvegarde automatique et restauration

« Réglages », onglet « Sauvegarde et mises à jour », puis « Régler la sauvegarde ». Tant que ce n'est pas fait, un rappel s'affiche sur la page « Certificats ». Si vous
sauvegardez déjà cette machine autrement, cliquez sur « J'ai déjà une sauvegarde » : il disparaît. Chaque jour, une copie chiffrée part sur une autre machine, sans arrêter
Certmanager. Elle contient tout ce qu'il faut pour le remonter : base, `master.key`, autorités internes (dont celle que les
agents reconnaissent), `server.json`, variables d'environnement et `audit.log`.

**La clé de restauration** s'affiche une seule fois, au moment du réglage. Gardez-la hors du serveur, dans un coffre de
mots de passe. Le serveur ne l'enregistre pas : il sait chiffrer une sauvegarde, pas la relire. **Sans cette clé, les
sauvegardes sont inutilisables. Avec elle et une sauvegarde, on obtient toutes vos clés privées.**

| Destination | À prévoir |
|---|---|
| Autre serveur ou NAS, en SFTP | un compte réservé et un dossier existant ; mot de passe ou clé SSH. L'empreinte de la machine est vérifiée à chaque fois |
| Partage Windows ou Samba | l'adresse du partage, comme `\\nas\sauvegardes\certmanager`, un dossier existant et un compte réservé, avec le droit d'écrire. Les échanges sont signés ; SMB 1 n'est pas pris en charge |
| Dossier monté | un partage réseau déjà monté sur la machine, ajouté dans `volumes` (`compose.yaml`), où le compte 10001 peut écrire |

- **Vérification** : après chaque envoi, Certmanager relit la sauvegarde à destination, la déchiffre, contrôle la base et
  essaie chaque clé privée. Une sauvegarde mauvaise compte comme un échec et n'efface pas les précédentes.
- **Test de restauration** : « Tester la restauration » refait ce contrôle avec votre clé. Faites-le après le réglage, puis de
  temps en temps : c'est la seule preuve que vous avez gardé la bonne clé.
- **Échec** : nouvel essai après 5 puis 10 minutes, puis toutes les heures. Une alerte part au troisième échec, puis environ une
  fois par jour, si l'e-mail ou le webhook est réglé. Un partage qui n'est plus monté est reconnu, grâce au fichier caché
  `.certmanager-…` posé à destination : ne le supprimez pas.
- **Durée** : la dernière sauvegarde de chaque jour est gardée, 30 jours par défaut.
- **Contre un rançongiciel** : le serveur peut effacer ses sauvegardes, donc un pirate qui le contrôle aussi. Activez les
  instantanés (snapshots) sur le NAS, ou copiez-y les fichiers ailleurs.
- **`compose.yaml` et `.env`** : compris depuis la 1.24, si le [bouton de mise à jour](#activer-le-bouton) est
  activé. Le conteneur ne voit pas ces fichiers : c'est `certupdater` qui en dépose une copie dans le dossier de données, à
  chaque changement. Si votre `compose.yaml` décrit aussi d'autres services, rien n'est copié, pour ne pas donner leurs mots de
  passe à Certmanager. « Réglages » dit ce qu'il en est ; s'ils ne sont pas compris, gardez-en une copie.
- **Non compris** : les scripts `dns_hook` ou `command`. Gardez-en une copie. La restauration rappelle leur nom.

### Essayer une sauvegarde

Sur n'importe quelle machine Linux avec Docker, même celle du vrai serveur, en root :

```sh
curl -fsSL https://github.com/alexisltrn12/Certmanager-by-alcyber.fr/releases/latest/download/install.sh | sh -s -- restore --test
```

La commande demande où est la sauvegarde (`\\serveur\partage\dossier`, `sftp://utilisateur@serveur/dossier` ou un fichier de la
machine), laquelle prendre, puis la clé de restauration. Elle démarre une copie de Certmanager et donne son adresse, sur le port 9443.
Regardez, connectez-vous, puis appuyez sur Entrée : tout est effacé, même si vous perdez la connexion à la machine avant.

Cette copie ne peut gêner ni votre vrai serveur, ni vos machines. Elle est sur un réseau Docker sans issue, et Certmanager
sait qu'il s'agit d'un essai : pas d'e-mail, de renouvellement, de sauvegarde ni d'agent. On peut la consulter et exporter une
clé, rien d'autre. Vos serveurs y sont affichés absents, et seul le compte `admin` peut s'y connecter. Si la machine s'éteint
pendant l'essai, `/opt/certmanager-essai` reste sur son disque : le prochain essai l'efface, ou supprimez-le à la main.

### Restaurer

Ce qui a changé depuis la dernière sauvegarde est perdu : un certificat importé entre-temps est à importer de nouveau, une
machine ajoutée entre-temps est à relier de nouveau. L'ancien serveur doit être arrêté. Gardez le même nom et le même port :
les agents se reconnectent alors seuls.

Sur la nouvelle machine, en root :

```sh
curl -fsSL https://github.com/alexisltrn12/Certmanager-by-alcyber.fr/releases/latest/download/install.sh | sh -s -- restore
```

Elle pose les mêmes questions que l'essai, remet tout dans `/opt/certmanager`, démarre Certmanager et active le bouton de mise
à jour. Elle refuse de toucher à une installation existante. Vos fichiers `compose.yaml` et `.env` reviennent tels quels ; un
fichier de plus, `compose.restauration.yaml`, indique où sont les données et les réglages restaurés. Gardez-le. Pour une
sauvegarde faite avant la 1.24, sans `compose.yaml`, celui d'origine est repris : si vous aviez changé les ports, remettez-les.
Celle d'un serveur installé sans Docker (1.17 à 1.24) garde ses ports, avec les [mêmes limites](#serveur-installé-sans-docker) que le passage à Docker.

Pour ne pas répondre aux questions : `--from ADRESSE`, `--key-file FICHIER` et `--yes`.

Rien n'est écrit si la sauvegarde est abîmée, si la clé n'est pas la bonne ou si le dossier n'est pas vide. Le format est celui
d'[age](https://age-encryption.org) : en dernier recours, `age -d -i cle.txt sauvegarde.tar.gz.age | tar xz` suffit.

Revenir à une version antérieure à la 1.17 efface ce réglage.

## Connexion par annuaire (Active Directory, LDAP)

Les droits de chacun viennent de son groupe dans l'annuaire :

| | Lecture seule | Opérateur | Administrateur |
|---|---|---|---|
| Voir les certificats, les serveurs et le journal, prendre un certificat sans sa clé | oui | oui | oui |
| Demander, importer, renouveler, installer sur un serveur déjà relié | | oui | oui |
| Indiquer le chemin des fichiers à écrire (Nginx, Apache, HAProxy, fichiers) | | | oui |
| Exporter une clé privée, supprimer ou restaurer un certificat | | | oui |
| Gérer un site déjà en service, le remettre comme avant | | | oui |
| Relier, retirer ou mettre à jour un serveur, changer les réglages | | | oui |
| Mettre à jour Certmanager | | | oui |

1. Dans l'annuaire, créez un groupe par rôle utile et un compte de lecture ordinaire. Seul celui des administrateurs est
   obligatoire.
2. Dans « Réglages », onglet « Sécurité », cliquez sur « Relier un annuaire ». Utilisez LDAPS (636) ou STARTTLS (389), avec le nom inscrit
   dans le certificat du contrôleur de domaine. S'il vient d'une autorité interne, collez le certificat de celle-ci.
3. Les membres de ces groupes se connectent avec leur identifiant habituel. Avec Active Directory, les groupes imbriqués
   sont suivis, mais pas le groupe principal des comptes (« Utilisateurs du domaine »). Dans plusieurs groupes à la fois,
   le rôle le plus fort l'emporte.

Les groupes des comptes connectés sont relus toutes les cinq minutes, et à chaque action qui redemande le mot de passe :
un compte retiré ou désactivé est déconnecté. Si l'annuaire est en panne, une session ouverte garde ses droits, 8 heures
au plus. Le compte administrateur local reste utilisable dans tous les cas : son identifiant est `admin`. Un compte de
l'annuaire qui porte ce nom ne peut donc pas se connecter.

Un opérateur choisit sur quel serveur relié un certificat est installé, avec sa clé : celui qui administre cette machine
peut donc la lire. Ne donnez pas ce rôle à quelqu'un qui administre un serveur relié sans avoir droit à toutes les clés.

Depuis la 2.0.1, un opérateur n'importe une nouvelle version que d'un certificat lui-même importé, et venant d'une autorité
reconnue ou de la même autorité que le précédent. Pour une autorité interne, joignez son certificat au fichier. Le certificat
de l'interface et ceux obtenus par une source sont réservés aux administrateurs.

**Depuis une version antérieure à la 1.14 :** les membres du groupe déjà choisi restent administrateurs. À leur prochaine
connexion, ils doivent activer la double authentification. Ajoutez ensuite les deux autres groupes avec « Modifier ».

## Double authentification (TOTP)

Elle est exigée pour tous les comptes. Depuis la 2.0, cela vaut aussi pour le compte administrateur local. Elle s'active à la
connexion : scannez le QR code avec une application (Google Authenticator, Aegis, Bitwarden…) et saisissez le code
affiché. Dix codes de secours vous sont alors donnés, une seule fois : chacun remplace un code de l'application, une fois.
L'heure du serveur doit être juste.

Pour changer de téléphone, ouvrez « Réglages », onglet « Sécurité » : « Changer de téléphone » pour un compte de l'annuaire,
« Désactiver » pour le compte local, qui en active alors une nouvelle aussitôt. Si un compte de l'annuaire a aussi perdu ses codes de secours, un administrateur
réinitialise sa double authentification dans « Comptes de l'annuaire ». Tant qu'un compte n'a pas activé la sienne, celui
qui connaît son mot de passe peut le faire à sa place : l'activation est notée dans le journal.

Accès perdu au compte administrateur local ? Voir la partie suivante.

## Mot de passe ou double authentification perdus

Pour le compte administrateur local, `admin`. Sur la machine qui héberge Docker, en root, copiez ce bloc en entier. Il
désactive la double authentification, crée un nouveau mot de passe et l'affiche à la dernière ligne :

```sh
cd /opt/certmanager && docker compose stop && {
  docker compose run --rm -T certmanager reset-totp </dev/null
  docker compose run --rm -T certmanager reset-password </dev/null
  docker compose up -d --wait
  docker compose exec -T certmanager cat /data/initial-password.txt </dev/null
}
```

`/opt/certmanager` est le dossier de `compose.yaml` : changez-le si le vôtre est ailleurs. Certmanager s'arrête quelques
secondes. Les données et les certificats sont conservés, et vos sites continuent de fonctionner.

- « la double authentification n'est pas active » : sans gravité, elle était déjà désactivée. La suite continue.
- Seul le mot de passe est perdu : retirez la ligne `reset-totp`.
- Seule la double authentification est perdue : retirez la ligne `reset-password` et celle qui contient `cat`.
- L'interface ne répond plus après une ancienne commande : `cd /opt/certmanager && docker compose up -d --wait`.

Connectez-vous ensuite avec `admin`, activez de nouveau la double authentification quand la page le demande, puis changez ce
mot de passe dans « Réglages », onglet « Sécurité ».
Pour un compte de l'annuaire, le mot de passe se change dans l'annuaire.

## API en lecture pour vos applications et votre supervision

Une application interne ou un outil de supervision (Zabbix, Centreon, PRTG…) peut lire l'état de Certmanager en JSON. Rien
ne peut être modifié par cette API. Elle est fermée tant qu'aucune clé n'existe.

1. Dans « Réglages », onglet « Sécurité », « API pour vos applications et votre supervision », cliquez sur « Créer une clé pour une application ».
   Votre mot de passe est redemandé, et la clé ne s'affiche qu'une fois.
2. Envoyez-la dans l'en-tête `Authorization` de chaque demande :

   ```sh
   curl -H "Authorization: Bearer cmk_…" https://votre-serveur/api/v1/status
   ```

| Droits de la clé | Ce qu'elle lit | Durée |
|---|---|---|
| **État seulement** | `/api/v1/status` : des nombres, des dates et la version, sans nom de serveur ni de domaine | 1 an, 5 ans ou sans expiration |
| **Lecture complète** | toutes les adresses ci-dessous, avec les noms, les chemins des fichiers et les messages du journal | 90 jours, 1 an ou sans expiration |

Une clé sans expiration reste valable jusqu'à ce que vous la supprimiez : gardez-la dans un coffre, et supprimez-la dès que
l'application ne sert plus. « Réglages » affiche la dernière utilisation de chaque clé. La durée d'une clé ne se change pas après
sa création : créez-en une autre, puis supprimez l'ancienne.

**Jamais donnés par l'API** : les clés privées, les mots de passe, les jetons et les réglages. Une clé d'application n'ouvre ni
l'interface ni l'accès des IA, et la clé d'une IA n'ouvre pas cette API.

### Les adresses

| Adresse (`GET`) | Réponse | Paramètres facultatifs |
|---|---|---|
| `/api/v1/status` | résumé d'état | `days` : délai de `expiring`, 30 par défaut |
| `/api/v1/certificates` | `certificates` : certificats gérés, le plus proche de l'expiration d'abord | `expires_within_days`, `search` (nom ou domaine) |
| `/api/v1/certificates/{id ou nom}` | `certificate`, son empreinte et ses `installations` | |
| `/api/v1/servers` | `servers` : machines reliées, `online`, `last_seen`, version de l'agent | |
| `/api/v1/installations` | `installations` : certificat, serveur, `status` et message | `status` : `ok`, `pending` ou `failed` |
| `/api/v1/discovered-certificates` | `certificates` trouvés par SSL Discovery, 200 au plus, et leur nombre `total` | `expires_within_days`, `include_managed=true` |
| `/api/v1/events` | `events` : journal, le plus récent d'abord | `level` (`info`, `warn`, `error`), `search`, `limit` (50 par défaut, 200 au plus) |

Les dates sont en UTC. Une erreur contient `{"error": "…"}` avec l'un de ces codes : `400` paramètre incorrect, `401` clé absente,
inconnue ou expirée, `403` droits insuffisants, `404` élément introuvable, `503` base de Certmanager indisponible. Des champs peuvent s'ajouter
d'une version à l'autre : ignorez ceux que vous ne connaissez pas.

Exemple en Python :

```python
import os, requests

r = requests.get("https://votre-serveur/api/v1/certificates",
                 headers={"Authorization": "Bearer " + os.environ["CERTMANAGER_KEY"]},
                 params={"expires_within_days": 30}, timeout=10)
r.raise_for_status()
for c in r.json()["certificates"]:
    print(c["name"], c["days_left"])
```

Appelez l'API depuis le serveur de votre application, pas depuis la page web : la clé y serait visible, et le navigateur
bloque cet appel vers un autre site.

### Le résumé d'état

```json
{
  "status": "warning", "status_code": 1, "problems": ["servers_offline"],
  "now": "2026-12-26T08:00:00Z", "version": "1.35.0",
  "certificates": {"total": 12, "expiring": 0, "expired": 0, "failed": 0, "revoked": 0, "expiring_within_days": 30},
  "installations": {"total": 15, "failed": 0},
  "servers": {"total": 8, "online": 7, "offline": 1},
  "backup": {"status": "ok", "ok": true, "last_success": "2026-12-26T01:00:04Z", "age_hours": 6, "consecutive_failures": 0},
  "key": {"expires_at": "2027-12-26T07:55:00Z", "days_left": 364}
}
```

Dans `key`, `expires_at` et `days_left` valent `null` pour une clé sans expiration.

`status` vaut `ok`, `warning` ou `critical`, et `status_code` 0, 1 ou 2. La réponse HTTP reste `200` dans les trois cas. Si
Certmanager est arrêté, rien ne répond : réglez aussi une alerte pour cela dans votre outil.

| Code dans `problems` | Gravité | Signification |
|---|---|---|
| `certificates_expired` | critique | certificat expiré |
| `certificates_expiring_urgent` | critique | il expire dans 7 jours au plus |
| `certificates_expiring` | alerte | il expire dans le délai `days` |
| `certificates_failed` | alerte | la dernière demande ou le dernier renouvellement a échoué |
| `installations_failed` | alerte | une installation a échoué sur un serveur |
| `servers_offline` | alerte | un serveur n'a pas répondu depuis 5 minutes |
| `backup_failed`, `backup_late` | alerte | la dernière sauvegarde a échoué, ou date de plus de 26 heures |
| `backup_disabled` | alerte | aucune sauvegarde automatique ; masquez le rappel dans l'interface si vous sauvegardez autrement |

`expiring` ne compte pas un certificat que Certmanager renouvelle seul et sans erreur : un certificat court ne déclenche donc
pas d'alerte à chaque cycle. Il est compté si son renouvellement échoue ou prend plus d'un jour de retard. Un certificat
révoqué est seulement compté dans `revoked`.

### Dans votre outil de supervision

- **Zabbix** : un élément « Agent HTTP » vers `/api/v1/status`, avec l'en-tête `Authorization`, de type texte. Puis des éléments
  dépendants avec un prétraitement JSONPath, par exemple `$.status_code`, `$.certificates.expiring` ou `$.servers.offline`.
- **PRTG** : le capteur « REST Custom v2 », avec l'en-tête `Authorization: Bearer %restbearertoken` et les mêmes chemins JSONPath, un par canal.
- **Centreon, Nagios, Icinga** : la sonde [check-certmanager.sh](examples/check-certmanager.sh), qui ne demande que `curl`.

Une demande par minute suffit. L'outil doit reconnaître l'autorité du certificat de Certmanager : ne désactivez pas la vérification.

### À savoir

- **Journal** : la création et la suppression d'une clé y sont notées, ainsi que sa première utilisation depuis une adresse,
  à nouveau possible après un redémarrage. Les lectures ne le sont pas une par une.
- **Compte de l'annuaire** : une clé « Lecture complète » créée par un compte de l'annuaire est supprimée s'il n'est plus administrateur, et
  refusée si l'annuaire ne répond plus depuis 8 heures. Pour une application durable, créez-la avec le compte administrateur
  local. Une clé « État seulement » ne dépend pas de l'annuaire.
- **Réseau** : l'API est sur le port de l'interface, jamais sur le port réservé aux machines extérieures. Elle ne répond pas
  pendant un essai de restauration.
- Une version antérieure à la 1.35 refuse ces clés. La 1.35 refuse celles sans expiration, y compris pour une IA.

## Interroger Certmanager avec une IA (MCP)

Une IA qui prend en charge [MCP](https://modelcontextprotocol.io), comme Claude Code, peut répondre à des questions comme
« Quels certificats expirent ce mois-ci ? » ou « Pourquoi l'installation sur SRV-WEB a-t-elle échoué ? ». Cet accès est
fermé tant qu'aucune clé API n'existe.

1. Dans « Réglages », onglet « Sécurité », « Accès pour une IA (MCP) », cliquez sur « Créer une clé API ». Choisissez ses droits et sa durée
   (30 jours, 90 jours, 1 an, ou sans expiration : elle reste alors valable jusqu'à sa suppression). Votre mot de passe est redemandé. La clé ne s'affiche qu'une fois.
2. Sur l'ordinateur où se trouve l'IA, lancez la commande affichée. Pour Claude Code :

   ```sh
   claude mcp add --transport http --scope user certmanager https://votre-serveur/mcp --header "Authorization: Bearer cmk_…"
   ```

   Pour une autre IA : un serveur MCP « Streamable HTTP » à la même adresse, avec le même en-tête.

| | Lecture seule | Opérateur | Administrateur |
|---|---|---|---|
| Certificats, serveurs, installations, journal, SSL Discovery, sources | oui | oui | oui |
| Demander ou renouveler un certificat, relancer une installation ou SSL Discovery, régler le renouvellement | | oui | oui |
| Corbeille (mettre, voir, restaurer), mise à jour des agents | | | oui |

**Jamais accessible à une IA**, même avec une clé administrateur : les clés privées, les mots de passe et les jetons, les
réglages, la mise à jour de Certmanager, l'ajout ou le retrait de serveurs, les suppressions définitives, et la création d'installations. Cette dernière
choisit où un agent écrit une clé privée : un texte piégé lu par l'IA pourrait la faire déposer dans un dossier public.

- **Ce qui sort de chez vous** : les noms de vos serveurs et de vos domaines, les chemins des fichiers et les messages du
  journal sont envoyés au fournisseur de l'IA. En entreprise, faites-le valider, ou utilisez une IA hébergée chez vous.
- **Confirmation** : l'IA reçoit la consigne de demander votre accord avant chaque action, mais Certmanager ne peut pas
  vérifier qu'elle le fait. Pour être sûr que rien ne change, créez une clé en lecture seule.
- **Limites** : 20 actions par heure et par clé, et pas de renouvellement d'un certificat obtenu depuis moins de 24 heures.
- **Journal** : chaque action y est notée avec le nom de la clé et l'adresse, comme la première utilisation depuis une
  nouvelle adresse. Les simples lectures ne le sont pas une par une.
- **Compte de l'annuaire** : ses clés sont supprimées dans les cinq minutes s'il n'est plus administrateur, et refusées
  si l'annuaire ne répond plus depuis 8 heures.
- **Réseau** : l'IA doit pouvoir joindre le serveur. N'ouvrez pas Certmanager sur Internet pour cela. Si son certificat vient
  d'une autorité interne, l'ordinateur de l'IA doit la reconnaître (pour Claude Code, variable `NODE_EXTRA_CA_CERTS`).

Revenir à une version antérieure à la 1.15 supprime les clés API.

## Exporter un certificat

Ouvrez le certificat, puis « Exporter » : PFX, ZIP (certificat, chaîne et clé séparés), PEM en un seul fichier, ou
certificat sans clé. Votre mot de passe est redemandé dès que la clé privée est incluse, et l'export est noté dans le
journal avec le nom du compte. Hors PFX, la clé n'est pas chiffrée dans le fichier : effacez-le après usage.

Un mot de passe PFX par défaut se définit dans « Réglages », onglet « Certificats », ou en cochant la case à l'export. Chaque export PFX propose
ensuite ce mot de passe ou un autre. Il est chiffré et n'est plus affiché. Il ne change ni les fichiers déjà exportés,
ni les fichiers PKCS#12 écrits par les agents (`p12_password`).

## Révoquer un certificat

Si une clé privée a été volée ou exposée, ouvrez le certificat, puis « Révoquer ». L'autorité annonce alors qu'il n'est plus
valable. Toutes ses versions encore valables sont annulées, et un remplaçant avec une nouvelle clé est demandé aussitôt,
puis installé par les agents. Seul un administrateur peut le faire, avec son mot de passe. **Une révocation ne s'annule pas.**

- Si une machine a été piratée, sécurisez-la d'abord : sinon, la nouvelle clé pourrait être volée aussi.
- Si la demande du remplaçant échoue, elle est refaite jusqu'à réussir, même sans renouvellement automatique.
- Cela vaut pour les sources ACME, comme Let's Encrypt. Pour un certificat importé, signé par AD CS ou par l'autorité interne,
  adressez-vous à l'autorité qui l'a délivré ; l'autorité interne de Certmanager ne publie pas de liste de révocation.
- Tous les navigateurs ne vérifient pas les révocations : remplacez aussi le certificat partout où il a été copié.
- Revenir à une version antérieure à la 1.19 fait oublier à Certmanager quels certificats sont révoqués.

## Corbeille des certificats

Un certificat supprimé va dans « Réglages », onglet « Certificats », puis « Corbeille des certificats », avec sa clé privée. Tant qu'il y est, il
n'est plus renouvelé et n'envoie plus d'alerte d'expiration. Vous pouvez le restaurer, le supprimer définitivement ou
vider toute la corbeille : rien ne s'efface tout seul. Un certificat encore installé sur un serveur ne peut pas être
supprimé : retirez d'abord ses déploiements. Une source ne peut pas être supprimée tant qu'un certificat de la corbeille
en dépend : il ne pourrait plus être renouvelé une fois restauré.

Si son nom a été repris entre-temps, le certificat revient sous un nom proche, comme `www.exemple.fr (2)`. Revenir à une
version antérieure à la 1.11 vide la corbeille.

## Langue de l'interface

Français, anglais, espagnol, italien, portugais ou allemand. L'interface suit la langue du navigateur ; changez-la sur la
page de connexion ou dans « Réglages », onglet « Général », puis « Apparence ». Le choix est gardé dans le navigateur.

Le journal et les erreurs du serveur sont traduits à l'affichage. Restent en français : le contenu des alertes (e-mail et webhook),
`audit.log`, la ligne de commande et cette documentation.

## Thème clair ou sombre

Le bouton « Changer de thème » du menu passe de l'un à l'autre. Dans « Réglages », onglet « Général », puis « Apparence », vous pouvez aussi
suivre l'appareil (par défaut). Le choix est gardé dans le navigateur : chaque personne a le sien, et il s'applique aussi
à la page de connexion.

## Mettre à jour le serveur

Quand une version plus récente est publiée, « Version … disponible » s'affiche en bas du menu. Cliquez dessus, puis sur
« Mettre à jour maintenant ». Certmanager s'arrête une minute environ ; vos sites, eux, continuent de fonctionner. Rien ne
s'installe sans ce clic. Pour cela, le serveur interroge `api.github.com` toutes les 5 minutes, sans rien envoyer
sur votre installation. Pour l'en empêcher : `"check_updates": false` dans `server.json`, ou la variable
`CERTMANAGER_CHECK_UPDATES=false`.

### Activer le bouton

Si vous avez installé Certmanager avec la commande unique, c'est déjà fait. Sinon, la même commande suffit pour une installation
déjà en service : elle ne fait alors rien d'autre. Vous pouvez aussi suivre les étapes ci-dessous.

Il faut Certmanager 1.22.0 ou plus récent et, une seule fois, installer `certupdater`, un petit programme placé à côté. Il faut
systemd sur la machine. « Réglages », onglet « Sauvegarde et mises à jour », affiche la commande à lancer sur la
machine qui héberge Docker, en root : elle prend `certupdater` dans l'image, puis l'installe. `compose.yaml` doit utiliser l'image
`ghcr.io/alexisltrn12/certmanager:latest`, et n'est jamais modifié.

Pourquoi un programme à part ? Certmanager garde vos clés et répond sur le réseau. Lui donner le contrôle de Docker
reviendrait à donner toute la machine à celui qui le piraterait. `certupdater` a ce
contrôle, mais n'ouvre aucun port. Certmanager ne peut lui transmettre qu'un numéro de version, et il n'installe qu'une version plus
récente, signée par l'auteur du projet.

### Ce qui se passe

1. `certupdater` télécharge la nouvelle version, vérifie sa signature et l'essaie. En cas de refus, rien n'a été arrêté.
2. Il arrête Certmanager, copie toutes ses données dans `/var/lib/certupdater`, puis démarre la nouvelle version.
3. Si elle ne répond pas, ou s'arrête aussitôt, il remet l'ancienne version et ses données. L'erreur s'affiche dans l'interface,
   et une alerte part. Même chose si la machine redémarre au milieu.

L'ancienne version et la copie des données sont gardées sept jours, puis effacées. **La copie contient vos clés**, comme le
dossier de données ; seul root peut la lire. Pour revenir en arrière pendant ce délai, sur la machine :
`sudo certupdater rollback --yes`. Ce qui a changé dans Certmanager depuis la mise à jour est alors perdu.

Cette copie reste sur la même machine : elle ne remplace pas la [sauvegarde automatique](#sauvegarde-automatique-et-restauration).
En cas de souci : `journalctl -u certupdater`. Pour retirer le bouton : `sudo certupdater uninstall`. Si vous déplacez le dossier de
données ou celui de `compose.yaml`, relancez l'installation de `certupdater`.

### À la main

Faites d'abord une sauvegarde (« Sauvegarder maintenant », dans « Réglages »). Puis, dans le dossier de `compose.yaml`, en root :

```sh
docker compose pull && docker compose up -d --wait
```

Les données et la configuration sont conservées. Les agents déjà installés continuent de fonctionner sans mise à jour, mais
l'onglet « SSL Discovery » demande des agents 1.2.0.

### Sans accès à Internet

Certmanager fonctionne sans Internet, sauf pour demander et renouveler des certificats auprès d'une autorité en ligne, comme
Let's Encrypt. Le menu affiche alors « Mises à jour non vérifiées » : regardez les [versions publiées](../../releases)
depuis un autre appareil.

Sur une machine reliée à Internet, préparez l'image (`linux/arm64` pour un serveur ARM) :

```sh
docker pull --platform linux/amd64 ghcr.io/alexisltrn12/certmanager:latest
docker save -o certmanager.tar ghcr.io/alexisltrn12/certmanager:latest
```

Copiez `certmanager.tar` sur le serveur, puis, dans le dossier de `compose.yaml`, sans `docker compose pull` :

```sh
docker load -i certmanager.tar && docker compose up -d --wait
```

Les agents prennent ensuite leur mise à jour sur le serveur : ils n'ont pas besoin d'Internet.

### Depuis une très ancienne version

Vous pouvez passer directement de n'importe quelle version à la dernière, depuis la 1.0 : les étapes intermédiaires ne servent à
rien. Certificats, clés, réglages et machines reliées sont repris, et les anciens agents continuent de fonctionner en attendant
[leur propre mise à jour](#mettre-à-jour-les-agents). Faites d'abord une sauvegarde ou une copie du dossier de données.

- **Dans Docker** (1.8 ou plus récent) : [à la main](#à-la-main), ou avec le bouton à partir de la 1.22.
- **Sans Docker** (1.24 ou plus ancien) : voir ci-dessous.

### Serveur installé sans Docker

Depuis la 1.25, le serveur ne fonctionne que dans Docker. Sur une installation plus ancienne, le bouton de mise à jour échoue donc avec
le message « certserver est absent de l'archive », sans rien casser. Lancez plutôt, sur cette machine, en root :

```sh
curl -fsSL https://github.com/alexisltrn12/Certmanager-by-alcyber.fr/releases/latest/download/install.sh | sh
```

La commande reconnaît l'ancien serveur et propose de le passer dans Docker (depuis la 1.37). Elle l'arrête, copie ses données dans
`/opt/certmanager`, puis démarre la dernière version avec les mêmes ports, les mêmes réglages et la même autorité : les agents se
reconnectent seuls. L'ancien dossier n'est pas modifié. Si quelque chose échoue, l'ancien serveur est relancé. Pour ne pas répondre à la
question : `| sh -s -- --yes`.

Elle refuse, sans rien toucher, si `server.json` dépend de fichiers ou de programmes de la machine : `tls_cert`, `dns_hook`, `command`,
`ca_file`, ou une autorité rangée hors du dossier de données. Elle refuse aussi, si un port inférieur à 1024 est ouvert, un proxy ou un
serveur d'e-mail déclaré sur `127.0.0.1`, car cette adresse désigne alors le conteneur ; et un service qui reçoit des variables
d'environnement. Retirez ou remplacez le réglage nommé, par exemple `tls_cert` par
« [Ouvrir l'interface sans alerte](#ouvrir-linterface-sans-alerte-du-navigateur) », puis relancez la commande.

Si un agent est installé sur cette même machine, son adresse peut changer : une alerte demande alors de confirmer « C'est normal ».
Si l'ancienne machine est perdue, sa sauvegarde automatique (1.17 ou plus récent) se
[restaure](#sauvegarde-automatique-et-restauration) dans Docker de la même façon.

### Mettre à jour les agents

Le serveur contient les agents de sa propre version. Mettez-le donc à jour d'abord, puis, dans « Serveurs », cliquez sur
« Mettre à jour » pour une machine, ou sur « Mettre à jour … agents » pour toutes.

- **Agents 1.9.0 ou plus récents** : l'agent s'en charge en une minute environ, et reste relié. Il n'accepte qu'une version
  plus récente que la sienne et signée par l'auteur du projet : un serveur central piraté ne peut pas lui faire installer
  autre chose. Il essaie la nouvelle version avant de l'installer, puis revient seul à l'ancienne si elle ne démarre pas ou
  ne joint pas le serveur. L'échec s'affiche dans « Serveurs » et déclenche une alerte.
- **Agents plus anciens** : le bouton donne une commande à lancer une dernière fois sur la machine.

À la main, `sudo ./certagent install` (sous Windows, `certagent.exe install`) avec le nouveau fichier fonctionne toujours.

### Passer à la 1.8.0 : la base de données

Depuis la 1.8.0, les données sont dans une base SQLite, `certmanager.db`, au lieu de `certmanager.json` et
`discovery.json`. Il n'y a rien à installer. Au premier démarrage, le serveur y reprend vos données, les relit pour les
comparer, puis renomme les anciens fichiers en `.importe`. En cas d'erreur, il ne démarre pas et ne modifie pas ces fichiers.

Pour revenir à la 1.7 : arrêtez le service, déplacez `certmanager.db` ailleurs, retirez `.importe` du nom des deux
fichiers, puis installez l'ancienne version. Vous retrouvez l'état d'avant la mise à jour : ce qui a changé depuis est
perdu. Une fois la nouvelle version adoptée, effacez les fichiers `.importe`, car ils contiennent vos clés chiffrées.

## Adresse des agents

L'accès d'un agent tient dans un fichier, `agent.json`. Copié sur une autre machine, il permettrait d'obtenir les clés
privées des certificats installés sur ce serveur. Certmanager retient donc les adresses IP d'où chaque agent se connecte
(les dix dernières ; en IPv6, le réseau /64). Une adresse jamais vue s'affiche dans « Serveurs » et déclenche une alerte.

- **Vous avez changé l'adresse de la machine** : cliquez sur « C'est normal ». Cette adresse ne sera plus signalée.
- **Vous n'avez rien changé** : retirez le serveur, son accès est coupé aussitôt. Remplacez ensuite ses certificats.

L'agent n'est pas bloqué en attendant, pour ne pas empêcher un renouvellement. Si vos machines changent souvent d'adresse,
décochez ce sujet dans « Choisir les notifications » : l'avertissement reste affiché dans « Serveurs ». La première adresse
vue après la mise à jour en 1.20 sert de référence. Derrière un proxy, déclarez-le dans
[`trusted_proxies`](#derrière-nginx-ou-un-autre-proxy), sinon tous les agents semblent avoir la même adresse. Une copie
utilisée depuis la même adresse, par exemple derrière la même box, n'est pas détectée ainsi : c'est le rôle de la partie suivante.

## Machine clonée

Cloner une machine déjà reliée copie aussi l'accès de son agent. Depuis la 1.21, une seule machine peut s'en servir : la copie
est bloquée, ne reçoit ni certificat ni clé, et une alerte part. L'originale continue comme avant. Certmanager reconnaît une
copie à deux indices :

- **le matériel** : l'identifiant du système (`machine-id`, `MachineGuid` sous Windows) ou toutes les cartes réseau ont changé.
  Un clone Proxmox reçoit une nouvelle adresse MAC : il est bloqué dès son premier passage. L'agent n'envoie que des empreintes ;
- **un ticket à usage unique**, remplacé à chaque passage : même si la copie est identique, une seule des deux peut suivre.

Que faire :

- **Vous avez cloné la machine** : « Ajouter un serveur », puis collez la commande sur la copie. Elle devient un serveur à part.
  Si son nom est déjà pris, ajoutez `--name autre-nom` après `enroll`. Les certificats copiés par le clonage y sont toujours :
  effacez-les si elle n'en a pas besoin.
- **C'est la même machine** (cartes réseau remplacées, restauration avec une nouvelle adresse MAC) : cliquez sur « C'est la même
  machine ». L'autre sera bloquée si elle se connecte encore.
- **Vous ne la connaissez pas** : retirez le serveur, puis remplacez ses certificats.

Un instantané ou une sauvegarde restaurés sur la même machine ne demandent rien : l'agent est admis de nouveau au bout d'une
dizaine de minutes. Restaurer Certmanager lui-même ne bloque pas les agents.

Limites :

- il faut l'agent 1.21.0 ou plus récent, sur la machine d'origine. La première machine vue avec cet agent sert de référence : si
  une copie existe déjà, reliez-la à part avant la mise à jour ;
- une copie identique en tout point, adresse MAC comprise, est admise si l'originale est éteinte depuis plus de dix minutes. Au
  retour de l'originale, c'est elle qui est bloquée, avec une alerte : « C'est la même machine » lui rend sa place ;
- le mieux reste d'installer l'agent après le clonage, pas dans le modèle.

## Remplacement de l'autorité interne

Certmanager crée sa propre autorité, qui prouve aux agents qu'ils parlent bien à ce serveur. Vous choisissez sa durée à la
première connexion : 10, 20 ou 50 ans. Dans le doute, gardez 10 ans. Plus elle dure, plus longtemps un voleur de sa clé pourrait
s'en servir. Elle se remplace sans relier les machines à nouveau (serveur et agents 1.21.0 ou plus récents).

- **Tout seul** : un an avant la fin, le serveur crée la nouvelle autorité et l'envoie aux agents, sur la liaison que
  l'ancienne protège encore. Il change quand tous la connaissent, ou au bout de 30 jours. La nouvelle dure autant que l'ancienne.
- **Machines éteintes, agents anciens** : après le changement, le serveur présente aussi la nouvelle autorité signée par
  l'ancienne. Ces machines restent donc reliées jusqu'à la fin de l'ancienne. Mettez-les à jour d'ici là : leur liste est
  dans « Réglages », onglet « Certificats », partie « Autorité interne des agents », et une alerte part 60 jours avant.
- **Après la fin de l'ancienne** : « Relier à nouveau » donne une commande à lancer sur la machine. Son nom, ses sites et ses
  réglages sont gardés.
- **À la main** : « Remplacer maintenant », puis « Remplacement normal ». Vous pouvez y choisir une autre durée.

L'ancienne autorité est oubliée 90 jours après le changement, une fois tous les agents prêts. Une sauvegarde plus ancienne
que cela remettrait en service une autorité que les agents ne reconnaissent plus : il faudrait les relier à nouveau.

**Si l'autorité a été volée**, choisissez « Elle a été volée, ou je le crains ». Le voleur peut se faire passer pour le
serveur : rien ne peut plus être envoyé aux agents de façon sûre. Certmanager change donc d'autorité aussitôt et suspend
l'accès de toutes les machines. Lancez ensuite la commande affichée sur chacune : la même sert pour toutes, pendant 7 jours, et
peut passer par votre outil de déploiement (Ansible, GPO…). Les sites continuent de fonctionner, mais leurs certificats ne
sont plus renouvelés tant que la machine n'est pas reliée. Dans l'ordre :

1. sécurisez le serveur, sinon la nouvelle autorité peut être volée aussi ;
2. remplacez l'autorité, puis reliez les machines ;
3. remplacez les certificats de vos sites, dont les clés ont pu être lues ;
4. faites une nouvelle sauvegarde : les précédentes contiennent l'autorité volée.

Si vous avez ajouté `server-ca.crt` dans un navigateur, un proxy ou un autre programme, ajoutez-y aussi la nouvelle version du
fichier : avant la fin de l'ancienne, ou tout de suite en cas de vol. Ce remplacement ne concerne pas les [autorités de vos noms
privés](#autorité-interne-pour-vos-noms-privés),
ni un serveur qui utilise votre propre certificat (`tls_cert`).

Revenir à une version antérieure à la 1.21 après un remplacement : les agents qui ne connaissent pas encore la nouvelle
autorité ne pourront plus se connecter, et les accès suspendus sont rétablis.

## Réglages de l'agent

`/etc/certagent/agent.json` ou `C:\ProgramData\CertAgent\agent.json`. Redémarrez le service après une modification.

- `allowed_paths` : seuls dossiers où l'agent accepte d'écrire. `sudo certagent allow DOSSIER` en ajoute un et redémarre le service.
- `discovery_paths` : dossiers à analyser en plus pour « SSL Discovery », en lecture seule.
- `hooks` : actions locales. Le serveur central ne peut que citer leur nom, jamais envoyer une commande.
- `p12_password` : mot de passe des fichiers PKCS#12, à reporter dans la configuration de Tomcat.

```json
"hooks": {
  "tomcat": { "reload": ["systemctl", "restart", "tomcat10"] }
}
```

Une action reçoit `CERT_NAME`, `CERT_DOMAINS`, `CERT_FINGERPRINT` et `CERT_THUMBPRINT` en variables d'environnement.

## Sécurité et sauvegarde

- Les clés privées des certificats sont chiffrées (AES-256-GCM) avec `master.key`, dans le dossier de données. Pour la
  séparer des données, donnez-la dans la variable `CERTMANAGER_MASTER_KEY`.
- Les données sont dans `certmanager.db` (SQLite), réservée au serveur tant qu'il tourne. Gardez-la sur un disque local,
  pas sur un partage réseau.
- **Réglez la [sauvegarde automatique](#sauvegarde-automatique-et-restauration).** À la main, copiez tout le dossier de données,
  `master.key` compris, serveur arrêté. Sans elle, les clés privées sont perdues. Celui qui
  possède les deux peut tout lire : protégez cette sauvegarde.
- Les clés des autorités internes (`ca-*.key` et `server-ca.key`) sont chiffrées de la même façon depuis la 1.20 : au premier
  démarrage, le serveur chiffre celles d'une installation existante, sans changer d'autorité. Une clé que vous avez
  placée hors du dossier de données (`ca_key`) n'est pas modifiée.
- Ce chiffrement protège une copie des données **sans** `master.key`. Par défaut, elle est dans le même dossier : pour que
  quelqu'un qui copie tout le dossier ne puisse rien lire, donnez-la dans `CERTMANAGER_MASTER_KEY`.
- Les copies faites avant la 1.20 (instantanés, copies du dossier) contiennent encore les clés des autorités en clair :
  effacez-les quand vous n'en avez plus besoin.
- Revenir à une version antérieure à la 1.20 : ces versions ne savent pas lire les clés chiffrées et ne démarrent pas.
  Revenez à l'instantané ou à la sauvegarde d'avant la mise à jour.
- Le serveur détient toutes vos clés : limitez l'accès au port 8443 à votre réseau interne. Pour les machines extérieures,
  ouvrez le [port réservé aux agents](#relier-une-machine-hors-de-votre-réseau).
- Une personne qui n'utilise plus l'interface est déconnectée après 30 minutes. La durée se change dans « Réglages », onglet « Général »,
  « Déconnexion automatique », et vaut pour tous les comptes. Dans tous les cas, une session dure 8 heures au plus.
- Les connexions sont limitées à 5 essais ratés par quart d'heure et par adresse (par réseau /64 en IPv6), et à 5 par
  compte d'annuaire. Un code d'enrôlement sert une fois.
- Derrière un proxy, suivez la partie suivante : sinon, tous les visiteurs partagent la même limite.

### Derrière Nginx ou un autre proxy

Sans réglage, le serveur voit toutes les connexions venir du proxy : cinq mots de passe faux, tapés par n'importe qui,
bloquent alors tout le monde pendant un quart d'heure, et le journal n'indique pas la bonne adresse. Faites les deux :

1. Dans Nginx, transmettez l'adresse du visiteur et n'ouvrez l'interface qu'à votre réseau :

   ```nginx
   location / {
       allow 192.168.1.0/24;   # votre réseau
       deny all;
       proxy_pass https://127.0.0.1:8443;
       proxy_set_header Host $host;
       proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
   }
   ```

2. Dans `compose.yaml`, sous `environment`, déclarez l'adresse d'où le proxy se connecte, puis lancez `docker compose up -d` :

   ```yaml
   CERTMANAGER_TRUSTED_PROXIES: 172.18.0.1
   ```

   Si le proxy est installé sur la même machine, c'est en général l'adresse de la passerelle du réseau Docker : le journal
   de Certmanager l'affiche à la connexion.

N'y mettez que des proxys : une adresse déclarée ici peut se faire passer pour n'importe quel visiteur. Fermez aussi le
port 8443 aux machines qui n'en ont pas besoin, sinon elles contournent le filtre de Nginx.
- [Mot de passe ou double authentification perdus](#mot-de-passe-ou-double-authentification-perdus).

## Ce qui a été testé

| Fonction | État |
|---|---|
| Let's Encrypt avec Cloudflare | utilisé en conditions réelles |
| OVHcloud, Gandi, IONOS | environnement de test seulement : imitation de leur API, écrite d'après leur documentation, et Pebble ; pas encore essayé avec un vrai compte |
| Autre autorité ACME, codes EAB | environnement de test seulement (Pebble) ; pas encore essayé avec ZeroSSL ni DigiCert |
| Nginx sous Debian | utilisé en conditions réelles |
| Apache, HAProxy | environnement de test seulement |
| IIS, Bureau à distance | pas encore testé en conditions réelles |
| Nginx ou Apache dans Docker | environnement de test seulement (Docker 29 et Compose, x86-64 ; images nginx, nginx-unprivileged, httpd et php), retour arrière et arrêt brutal compris ; pas encore testé avec SELinux, `userns-remap` ni en IPv6 |
| Gérer un site déjà en service | environnement de test seulement (Nginx sous Debian avec systemd, Apache sous Ubuntu), retour arrière et arrêt brutal compris ; pas encore testé sous Red Hat ni en IPv6 |
| Serveur dans Docker | environnement de test seulement (x86-64) |
| Mise à jour directe depuis une ancienne version | environnement de test seulement : données et agents de 19 versions, de la 1.0 à la 1.33 |
| Passage à Docker d'un serveur installé sans lui | environnement de test seulement (x86-64) : 1.0, 1.8 et 1.24 |
| Certificats Let's Encrypt de 64 et 45 jours | calcul des dates vérifié ; pas encore essayé avec de vrais certificats de cette durée |
| Reprise des données de la 1.7 dans la base | environnement de test seulement, sous Linux |
| Alertes par e-mail | environnement de test seulement (STARTTLS, TLS) |
| Alertes sur les certificats non gérés, modèles des e-mails, choix des notifications | environnement de test seulement |
| Active Directory | environnement de test seulement (contrôleur de domaine Samba, LDAPS) |
| SSL Discovery sous Linux et sur le réseau | environnement de test seulement (Nginx) |
| SSL Discovery sous Windows | pas encore testé sur une vraie machine |
| Rôles, double authentification des comptes de l'annuaire | environnement de test seulement (Samba, OpenLDAP) |
| OpenLDAP | environnement de test seulement |
| Mise à jour des agents depuis l'interface | environnement de test seulement (Linux avec systemd), retour arrière compris |
| Annonce des nouvelles versions | environnement de test seulement, avec et sans Internet |
| Mise à jour du serveur depuis l'interface | environnement de test seulement (Docker Compose, x86-64) : version en panne, signature refusée et arrêt au milieu compris |
| Installation en une commande | environnement de test seulement (Debian avec systemd, x86-64) ; l'installation de Docker par cette commande n'a pas encore été essayée |
| Mise à jour du serveur sans Internet | pas encore testée |
| Mise à jour des agents sous Windows | pas encore testée sur une vraie machine |
| Double authentification (TOTP) | environnement de test seulement |
| Commande d'ajout sous Windows | syntaxe vérifiée, pas encore lancée sur une vraie machine |
| Accès pour une IA (MCP) | environnement de test seulement |
| API en lecture | environnement de test seulement (curl et la sonde `check-certmanager.sh`) ; pas encore essayée dans Zabbix, PRTG ni Centreon |
| Envoi du journal vers un SIEM | environnement de test seulement (rsyslog), pas encore essayé avec un SIEM du commerce |
| Sauvegarde vers un partage Windows, restauration en une commande sur une autre machine | utilisées en conditions réelles (compte de domaine, conteneur Proxmox avec Docker) |
| Sauvegarde en SFTP ou vers un partage Samba | environnement de test seulement (OpenSSH, Samba, Docker), avec perte complète du serveur ; pas encore essayé avec un NAS du commerce |
| Essai isolé d'une sauvegarde (`--test`) | environnement de test seulement (Docker 29, x86-64) : sauvegardes 1.22, 1.23 et 1.24, connexion coupée au milieu |
| Adresse de l'interface, renvoi de `http://` vers `https://` | environnement de test seulement (Chrome, agents 1.18 et 1.19 sous Linux) ; ports 443 et 80 pas encore essayés avec Docker |
| Contrôle avant installation | environnement de test seulement (Nginx sous Ubuntu) ; pas encore testé sous Windows |
| Révocation | environnement de test seulement (Pebble, l'autorité d'essai de Let's Encrypt) |
| Chiffrement des clés des autorités internes, alerte sur l'adresse des agents | environnement de test seulement (passage de la 1.19 à la 1.20 sous Linux, avec un agent 1.19 relié) |
| Remplacement de l'autorité interne | environnement de test seulement (Linux, agents 1.20 et 1.21, vol compris) ; pas encore testé sous Windows |
| Blocage d'une machine clonée | environnement de test seulement (Linux, deux machines avec le même agent, instantané restauré) ; pas encore testé avec un vrai clone Proxmox ni sous Windows |
| Port réservé aux agents (8444) | environnement de test seulement (Docker, agents 1.25 et 1.26 sous Linux, un pare-feu simulé) ; pas encore testé à travers une vraie box ni sous Windows |
| Contrôle du port réservé aux agents, déconnexion automatique | environnement de test seulement (Docker, Chrome) |
| Export PFX | relu avec OpenSSL et Java, pas encore importé sous Windows |

Vos retours sur ces points sont les bienvenus dans les [Issues](../../issues).

## Limites actuelles

- Un seul compte administrateur local. Un rôle vaut pour tous les certificats et tous les serveurs.
- Un seul serveur central, sans haute disponibilité. S'il s'arrête, les certificats installés continuent de fonctionner.
- Une machine retirée garde les certificats déjà installés : [révoquez-les](#révoquer-un-certificat) si elle est compromise.
- Les anciens certificats ne sont pas supprimés du magasin Windows.
- Un site déjà en service se gère en un clic avec Nginx et Apache sous Linux, dans Docker aussi, pas encore avec IIS ou HAProxy.

## Compiler

Go 1.26 ou plus récent. Les dépendances sont téléchargées par Go à la première compilation.

```sh
go test ./...
./build.sh
```

`build.sh` place les agents dans `certserver`. Compilé autrement, le serveur ne propose que le lien vers GitHub. Pour construire
l'image du serveur, remplacez la ligne `image` par `build: .` dans `compose.yaml`, puis lancez `docker compose up -d --build`.

### Signer les programmes

Sans signature, les agents et l'image que vous construisez s'installent, mais pas depuis les boutons « Mettre à jour ». Pour signer les vôtres :

1. Créez une clé sans phrase secrète, hors du dépôt : `ssh-keygen -t ed25519 -f certmanager-signature`.
2. Mettez la ligne de `certmanager-signature.pub` dans `internal/signing/release.pub`. Plusieurs clés sont acceptées, pour
   pouvoir en changer : les agents déjà installés doivent d'abord recevoir une version qui connaît la nouvelle.
3. Donnez la clé privée à `build.sh` dans la variable `CERTMANAGER_SIGNING_KEY`. Pour GitHub Actions, c'est un secret du
   dépôt, du même nom.

Celui qui possède cette clé, ou qui peut modifier le dépôt et y publier une version, peut installer un programme sur toutes
les machines : ne la mettez jamais sur le serveur central, et protégez le compte GitHub par une double authentification.

## Contribuer

Voir [CONTRIBUTING.md](CONTRIBUTING.md). Pour une faille de sécurité, suivez [SECURITY.md](SECURITY.md) au lieu
d'ouvrir une issue publique.

## Licence

[MIT](LICENSE). Les bibliothèques et la police de l'interface gardent leurs propres licences.

Le manchot Tux est de Larry Ewing, redessiné par [Garrett LeSage](https://github.com/garrett/Tux) (domaine public).
Windows et son logo sont des marques de Microsoft : ils servent seulement à indiquer le système d'une machine et ne sont
pas couverts par la licence MIT. Certmanager n'est ni affilié à Microsoft, ni approuvé par Microsoft.

Let's Encrypt™ is a trademark of Internet Security Research Group. All rights reserved. Son logo
(`internal/server/web/lets-encrypt.svg`) sert seulement à indiquer les sources qui utilisent Let's Encrypt et n'est pas
couvert par la licence MIT : consultez les [règles de l'ISRG](https://www.abetterinternet.org/trademarks) avant de le
reprendre. Certmanager n'est ni affilié à l'ISRG, ni approuvé par l'ISRG.
