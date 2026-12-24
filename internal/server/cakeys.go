package server

import (
	"bytes"
	"crypto"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"log"
	"os"
	"path/filepath"

	"certmanager/internal/pki"
)

// Clés des autorités internes : chiffrées avec la clé maîtresse, comme celles des certificats, mais dans leur fichier.
// Seuls les fichiers du dossier de données sont concernés : une clé placée ailleurs appartient à l'utilisateur,
// qui s'en sert peut-être avec un autre programme.

const (
	caKeyBlock = "CERTMANAGER ENCRYPTED KEY"
	caKeyLabel = "ca-key"
)

func (s *Store) sealCAKey(plain []byte) []byte {
	raw, _ := base64.StdEncoding.DecodeString(s.Seal(string(plain), caKeyLabel))
	return pem.EncodeToMemory(&pem.Block{Type: caKeyBlock, Bytes: raw})
}

// openCAKey rend la clé en clair, et dit si elle était chiffrée.
func (s *Store) openCAKey(b []byte) (plain []byte, sealed bool, err error) {
	p, _ := pem.Decode(b)
	if p == nil || p.Type != caKeyBlock {
		return b, false, nil
	}
	k, err := s.Unseal(base64.StdEncoding.EncodeToString(p.Bytes), caKeyLabel)
	return []byte(k), true, err
}

// ownsFile dit si path est un vrai fichier du dossier de données, ou un fichier encore à y créer.
func (s *Store) ownsFile(path string) bool {
	rel, err := filepath.Rel(filepath.Dir(s.path), path)
	if err != nil || !filepath.IsLocal(rel) {
		return false
	}
	st, err := os.Lstat(path)
	return errors.Is(err, os.ErrNotExist) || err == nil && st.Mode().IsRegular()
}

// writeCAKey enregistre une nouvelle clé d'autorité.
func (s *Store) writeCAKey(path string, key crypto.Signer) error {
	kp, err := pki.KeyPEM(key)
	if err != nil {
		return err
	}
	b := []byte(kp)
	if s.ownsFile(path) {
		b = s.sealCAKey(b)
	}
	return WriteFileAtomic(path, b, 0o600)
}

// protectCAKey chiffre une clé laissée en clair par une version antérieure à la 1.20. Un échec n'empêche pas
// de démarrer : la clé reste lisible, et l'essai est refait au prochain démarrage.
func (s *Server) protectCAKey(name, path string, plain []byte) {
	if !s.store.ownsFile(path) {
		log.Printf("La clé de l'autorité %s n'est pas dans le dossier de données : elle reste telle quelle (%s)", name, path)
		return
	}
	b := s.store.sealCAKey(plain)
	back, _, err := s.store.openCAKey(b)
	if err == nil && !bytes.Equal(back, plain) {
		err = errors.New("relecture incorrecte")
	}
	if err == nil {
		err = WriteFileAtomic(path, b, 0o600)
	}
	if err != nil {
		s.event("warn", "Clé de l'autorité interne %q non chiffrée : %v", name, err)
		return
	}
	s.event("info", "Clé de l'autorité interne %q chiffrée", name)
}
