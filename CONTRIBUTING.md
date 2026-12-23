# Contribuer

Les issues et les pull requests sont bienvenues, en français ou en anglais.

- **Signaler un problème** : indiquez la version, le système, le service concerné (Nginx, IIS…) et le message d'erreur.
  Retirez les noms de machines, adresses, jetons et mots de passe.
- **Proposer du code** : Go 1.26 ou plus récent. Avant d'envoyer :

  ```sh
  go vet ./...
  GOOS=windows go vet ./...
  go test ./...
  ```

- Ajoutez un test quand vous corrigez un bug.
- Testez les changements Windows (IIS, Bureau à distance) sur une machine jetable.
- Les dépendances sont dans `vendor/` : après un changement, lancez `go mod tidy` puis `go mod vendor`.
