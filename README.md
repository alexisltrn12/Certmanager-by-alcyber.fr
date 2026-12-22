# Certmanager

Un serveur central gère vos certificats. Un agent, sur chaque machine Windows ou Linux, les installe et les remplace.

```
 Sources                    certserver                       certagent
 ACME, AD CS, CA interne →  inventaire, renouvellement,  ←   demande ses certificats toutes les 60 s,
 fichiers PFX/PEM, CSR      alertes, interface web           installe, recharge, vérifie, revient en arrière
```

L'agent appelle le serveur en HTTPS. Aucun port n'est à ouvrir sur les machines gérées.

Les programmes compilés sont dans les « Releases » du dépôt. Pour les compiler vous-même, voir « Compiler ».

## 1. Installer le serveur (Linux)

```sh
sudo mkdir -p /etc/certmanager
sudo cp examples/server.json /etc/certmanager/server.json
sudo nano /etc/certmanager/server.json      # « hostnames » : le nom ou l'IP que les agents utiliseront
sudo ./bin/linux-amd64/certserver install      # ou le dossier linux-amd64 d'une release
sudo cat /var/lib/certmanager/initial-password.txt
```

Ouvrez `https://votre-serveur:8443` et changez le mot de passe dans « Réglages ». Le navigateur signale une autorité
inconnue : c'est normal, le serveur a créé la sienne. Pour l'éviter, renseignez `tls_cert` et `tls_key`, avec une
autorité que toutes vos machines reconnaissent déjà.

Sous Windows : même principe, avec `C:\ProgramData\CertManager\server.json` et `certserver.exe install` dans un
PowerShell administrateur. Choisissez par exemple `"data_dir": "C:/ProgramData/CertManagerData"`.

## 2. Relier une machine

Dans « Serveurs », cliquez sur « Ajouter un serveur ». Copiez l'agent sur la machine et lancez la commande affichée.
Le code sert une fois et expire après une heure.

## 3. Installer un certificat

« Déploiements », puis « Installer un certificat ». Ensuite, chaque nouvelle version est installée sans intervention.

| Service | Ce que fait l'agent |
|---|---|
| Nginx, Apache, HAProxy (Linux) | écrit les fichiers, teste la configuration, recharge |
| Fichiers | écrit PEM, fichier combiné ou PKCS#12, puis lance une action locale si vous en choisissez une |
| IIS | importe le certificat et l'associe au site |
| Bureau à distance | importe le certificat et l'applique |
| Magasin Windows | importe le certificat, puis lance une action locale (Exchange, SQL Server…) |

Le service doit déjà utiliser les chemins indiqués. Le dossier de destination doit exister.

Le champ « Contrôle » (par exemple `127.0.0.1:443`) fait vérifier le certificat réellement servi. En cas d'échec,
l'agent remet l'ancien et vous alerte, puis réessaie toutes les heures. Ce retour arrière couvre les fichiers et IIS,
pas le Bureau à distance ni les actions locales du magasin Windows.

## Let's Encrypt avec Cloudflare

1. Dans Cloudflare, créez un jeton API avec le modèle « Edit zone DNS », limité aux domaines voulus.
2. Dans « Réglages », cliquez sur « Ajouter Cloudflare » et collez le jeton. Il est contrôlé puis chiffré.
3. Dans « Certificats », demandez votre certificat, `*.exemple.fr` compris.

Le serveur crée l'enregistrement DNS de preuve, obtient le certificat, puis efface l'enregistrement. Il lui faut un
accès sortant vers `api.cloudflare.com` et `acme-v02.api.letsencrypt.org`. Rien n'est à ouvrir depuis Internet.

## Sources de certificats

Hors Cloudflare, elles se déclarent dans `issuers` (`server.json`), puis le serveur doit être redémarré.

| `type` | Usage | Réglages |
|---|---|---|
| `acme` | Let's Encrypt, ZeroSSL, step-ca… | `directory`, `email`, `challenge`, `eab_kid`, `eab_hmac`, `ca_file` |
| `local_ca` | autorité interne, créée au besoin | `ca_cert`, `ca_key`, `days` |
| `command` | tout le reste | `command` : reçoit la CSR sur l'entrée standard, écrit le certificat et sa chaîne en PEM |

Sans source, vous pouvez importer un PFX ou un PEM, ou créer une CSR à faire signer.

- **`http-01`** : l'autorité doit joindre `http://domaine/.well-known/acme-challenge/` sur ce serveur. Si le domaine
  pointe ailleurs, redirigez ce chemin vers le port 80 de certserver, ou utilisez `dns-01`.
- **`dns-01`** : nécessaire pour `*.exemple.fr`. Fournissez un script `dns_hook` (voir `examples/dns-nsupdate.sh`).
- **AD CS** : voir `examples/source-adcs.ps1`.
- Commencez par la source d'essai de Let's Encrypt : la vraie limite le nombre de demandes.

Le renouvellement se fait au dernier tiers de la validité, sauf réglage contraire. Après un échec : nouvel essai après
1 h, 2 h, 4 h… puis toutes les 24 h.

## Réglages de l'agent

`/etc/certagent/agent.json` ou `C:\ProgramData\CertAgent\agent.json`. Redémarrez le service après une modification.

- `allowed_paths` : seuls dossiers où l'agent accepte d'écrire.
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
- **Sauvegardez tout le dossier de données, `master.key` compris.** Sans elle, les clés privées sont perdues. Celui qui
  possède les deux peut tout lire : protégez cette sauvegarde.
- Les clés de l'autorité interne (`ca-*.key`) et de `server-ca.key` ne sont pas chiffrées : seuls les droits du
  dossier les protègent.
- Le serveur détient toutes vos clés : limitez l'accès au port 8443 à votre réseau interne.
- Mot de passe oublié : arrêtez le service, lancez
  `sudo -u certmanager certserver reset-password`, puis redémarrez-le.

## Limites actuelles

- Un seul compte administrateur, sans double authentification ni connexion par annuaire.
- Un seul serveur central, sans haute disponibilité. S'il s'arrête, les certificats installés continuent de fonctionner.
- Une machine retirée garde les certificats déjà installés : révoquez-les auprès de l'autorité si elle est compromise.
- Les anciens certificats ne sont pas supprimés du magasin Windows.

## Compiler

Go 1.24 ou plus récent. Les dépendances sont incluses dans `vendor/`.

```sh
go test ./...
./build.sh
```
