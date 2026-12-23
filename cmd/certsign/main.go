// certsign signe les agents pendant la publication d'une version (voir build.sh).
// Usage : certsign <dossier des agents>, avec la clé privée dans CERTMANAGER_SIGNING_KEY.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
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
	if len(os.Args) != 2 {
		log.Fatal("Usage : certsign <dossier des agents>")
	}
	if err := run(os.Args[1], os.Getenv("CERTMANAGER_SIGNING_KEY")); err != nil {
		log.Fatal("Signature des agents : ", err)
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

func run(dir, text string) error {
	key, err := parseKey(text)
	if err != nil {
		return err
	}
	files, err := filepath.Glob(filepath.Join(dir, "*-*"))
	if err != nil || len(files) == 0 {
		return fmt.Errorf("aucun agent dans %s", dir)
	}
	for _, f := range files {
		id := filepath.Base(f)
		if strings.Contains(id, ".") {
			continue
		}
		data, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		h := sha256.Sum256(data)
		sum := hex.EncodeToString(h[:])
		sig := signing.Sign(key, proto.AgentVersion, id, sum)
		if !signing.Verify(proto.AgentVersion, id, sum, sig) {
			return errors.New("CERTMANAGER_SIGNING_KEY ne correspond à aucune clé de internal/signing/release.pub")
		}
		if err := os.WriteFile(f+".sig", []byte(sig+"\n"), 0o644); err != nil {
			return err
		}
		fmt.Printf("%s signé, version %s\n", id, proto.AgentVersion)
	}
	return nil
}
