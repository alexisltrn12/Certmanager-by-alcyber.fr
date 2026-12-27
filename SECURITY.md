# Sécurité

Certmanager détient des clés privées. Merci de ne pas publier une faille avant qu'elle soit corrigée.

## Signaler une faille

Dans l'onglet « Security » du dépôt, cliquez sur « Report a vulnerability ». Le signalement reste privé. Si le bouton
est absent, ouvrez une issue sans aucun détail pour demander un contact privé.

Indiquez la version, le système et les étapes pour reproduire. N'envoyez jamais de vraie clé, de jeton ni de mot de passe.

## Vérifier la première installation

Les agents et les mises à jour du serveur sont signés (ed25519) : un agent n'installe une nouvelle version
que si sa signature correspond à la clé publique inscrite dans le programme. Cette vérification est automatique.

En revanche, la toute première installation du serveur télécharge `install.sh` et l'image Docker depuis GitHub,
sans ancre de confiance autre que GitHub lui-même. Pour une installation au niveau de sécurité maximal, vérifiez
avant de lancer la commande :

1. Téléchargez `install.sh` depuis la page de la version et lisez-le avant de le lancer. Son empreinte n'est pas dans
   `SHA256SUMS`, qui ne couvre que les archives des agents.
2. L'empreinte de l'image publiée est signée dans `certmanager-image.json`, joint à la version. Après le premier
   démarrage, comparez-la à l'image réellement tirée :
   `docker inspect --format '{{index .RepoDigests 0}}' ghcr.io/alexisltrn12/certmanager:latest`.

Les installations suivantes et toutes les mises à jour passent, elles, par la vérification de signature.

## Portée

Seule la dernière version publiée est corrigée. Le code n'a pas eu d'audit de sécurité externe.
