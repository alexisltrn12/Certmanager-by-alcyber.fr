// certsign signe les programmes pendant la publication d'une version (voir build.sh et la CI).
// La clé privée est dans CERTMANAGER_SIGNING_KEY.
//
//	certsign <dossier>              signe les agents du dossier, nommés d'après leur système
//	certsign <système> <programme>  signe un programme du serveur, certserver ou certupdater
//	certsign image <empreinte>      écrit sur la sortie la signature d'une image Docker
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"

	"certmanager/internal/proto"
	"certmanager/internal/signing"
)

func main() {
	log.SetFlags(0)
	key, err := parseKey(os.Getenv("CERTMANAGER_SIGNING_KEY"))
	switch {
	case err != nil:
	case len(os.Args) == 2:
		err = signAgents(key, os.Args[1])
	case len(os.Args) == 3 && os.Args[1] == "image":
		err = signImage(key, os.Args[2])
	case len(os.Args) == 3:
		err = signFile(key, os.Args[2], filepath.Base(os.Args[2])+"-"+os.Args[1])
	default:
		err = errors.New("arguments incorrects, voir le début de cmd/certsign/main.go")
	}
	if err != nil {
		log.Fatal("Signature : ", err)
	}
}

func parseKey(text string) (ed25519.PrivateKey, error) {
	// Un copier-coller depuis Windows ajoute des retours chariot.
	raw, err := ssh.ParseRawPrivateKey([]byte(strings.TrimSpace(strings.ReplaceAll(text, "\r", "")) + "\n"))
	var locked *ssh.PassphraseMissingError
	if errors.As(err, &locked) {
		return nil, errors.New("CERTMANAGER_SIGNING_KEY est protégée par une phrase secrète : créez une clé sans phrase secrète")
	}
	if err != nil { // le détail pourrait citer la clé
		return nil, errors.New("CERTMANAGER_SIGNING_KEY est illisible : collez le fichier entier, lignes BEGIN et END comprises")
	}
	key, ok := raw.(*ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("CERTMANAGER_SIGNING_KEY n'est pas une clé ed25519")
	}
	return *key, nil
}

func sign(key ed25519.PrivateKey, id, sum string) (string, error) {
	sig := signing.Sign(key, proto.AgentVersion, id, sum)
	if !signing.Verify(proto.AgentVersion, id, sum, sig) {
		return "", errors.New("CERTMANAGER_SIGNING_KEY ne correspond à aucune clé de internal/signing/release.pub")
	}
	return sig, nil
}

func signImage(key ed25519.PrivateKey, digest string) error {
	sum, ok := strings.CutPrefix(digest, "sha256:")
	if b, err := hex.DecodeString(sum); !ok || err != nil || len(b) != sha256.Size {
		return errors.New("empreinte d'image incorrecte")
	}
	sig, err := sign(key, signing.DockerImage, sum)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]string{"digest": digest, "signature": sig})
}

func signFile(key ed25519.PrivateKey, path, id string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	h := sha256.Sum256(data)
	sig, err := sign(key, id, hex.EncodeToString(h[:]))
	if err != nil {
		return err
	}
	fmt.Printf("%s signé, version %s\n", id, proto.AgentVersion)
	return os.WriteFile(path+".sig", []byte(sig+"\n"), 0o644)
}

func signAgents(key ed25519.PrivateKey, dir string) error {
	files, err := filepath.Glob(filepath.Join(dir, "*-*"))
	if err != nil || len(files) == 0 {
		return fmt.Errorf("aucun agent dans %s", dir)
	}
	for _, f := range files {
		id := filepath.Base(f)
		if strings.Contains(id, ".") {
			continue
		}
		if err := signFile(key, f, id); err != nil {
			return err
		}
	}
	return nil
}
