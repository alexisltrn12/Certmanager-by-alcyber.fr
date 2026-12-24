package server

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	restoreTmp = ".restauration-en-cours"
)

func openBackup(r io.Reader, key, dir string, audit bool) (*backupContent, error) {
	id, err := parseRecoveryKey(key)
	if err != nil {
		return nil, err
	}
	return readBackup(r, id, signKey(id).Public().(ed25519.PublicKey), dir, audit)
}

func (c *backupContent) describe(w io.Writer) {
	fmt.Fprintf(w, "Sauvegarde de %s, faite le %s par Certmanager %s.\n", c.Host, c.CreatedAt.Local().Format("02/01/2006 à 15:04"), c.Version)
	fmt.Fprintf(w, "Fichiers intacts, base lisible : %d certificat(s), %d serveur(s) relié(s).\n", c.Certs, c.Agents)
	if len(c.BadKeys) > 0 {
		fmt.Fprintf(w, "ATTENTION, clé privée déjà illisible avant la sauvegarde pour : %s\n", strings.Join(c.BadKeys, ", "))
	} else {
		fmt.Fprintln(w, "Toutes les clés privées ont été déchiffrées et correspondent à leur certificat.")
	}
}

// CheckBackup contrôle une sauvegarde comme le ferait une restauration, sans rien garder.
func CheckBackup(w io.Writer, r io.Reader, key string) error {
	tmp, err := os.MkdirTemp("", "certmanager-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	c, err := openBackup(r, key, tmp, false)
	if err != nil {
		return err
	}
	c.describe(w)
	return nil
}

func writeNew(p string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	return WriteFileAtomic(p, b, 0o600)
}

// unpackBackup recrée un dossier de données : rien n'y apparaît avant que toute la sauvegarde soit contrôlée. Elle met les données dans dir/sub, et ce que more ajoute dans dir. Tout est préparé dans un dossier à part.
func unpackBackup(r io.Reader, key, dir, sub string, more func(c *backupContent, tmp string) error) (*backupContent, error) {
	list, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		err = os.MkdirAll(dir, 0o700)
	}
	if err != nil {
		return nil, err
	}
	for _, e := range list {
		if e.Name() != "lost+found" {
			return nil, fmt.Errorf("%s n'est pas vide : choisissez un autre dossier, ou déplacez d'abord son contenu", dir)
		}
	}
	tmp := filepath.Join(dir, restoreTmp)
	data := filepath.Join(tmp, sub)
	defer os.RemoveAll(tmp)
	if err := os.MkdirAll(data, 0o700); err != nil {
		return nil, err
	}
	c, err := openBackup(r, key, data, true)
	if err != nil {
		return nil, fmt.Errorf("%w. Rien n'a été restauré", err)
	}
	for name, b := range c.small {
		if rel, ok := strings.CutPrefix(name, "data/"); ok {
			if err := writeNew(filepath.Join(data, filepath.FromSlash(rel)), b); err != nil {
				return nil, err
			}
		}
	}
	if err := more(c, tmp); err != nil {
		return nil, err
	}
	if list, err = os.ReadDir(tmp); err != nil {
		return nil, err
	}
	for _, e := range list {
		if err := os.Rename(filepath.Join(tmp, e.Name()), filepath.Join(dir, e.Name())); err != nil {
			return nil, err
		}
	}
	return c, os.Chmod(dir, 0o700)
}
