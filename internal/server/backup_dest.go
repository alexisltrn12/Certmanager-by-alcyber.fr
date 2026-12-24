package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// backupDest est le dossier où vont les sauvegardes, sur un partage monté ou sur une machine jointe en SFTP.
type backupDest interface {
	Create(name string) (io.WriteCloser, error)
	Open(name string) (io.ReadCloser, error)
	Rename(from, to string) error
	Remove(name string) error
	List() ([]string, error)
	Close() error
}

const sshTimeout = 15 * time.Second

// ---- Dossier ----

type folderDest string

func (d folderDest) at(name string) string { return filepath.Join(string(d), name) }

type syncedFile struct{ *os.File }

func (f syncedFile) Close() error { return errors.Join(f.Sync(), f.File.Close()) }

func (d folderDest) Create(name string) (io.WriteCloser, error) {
	f, err := os.OpenFile(d.at(name), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return syncedFile{f}, nil
}
func (d folderDest) Open(name string) (io.ReadCloser, error) { return os.Open(d.at(name)) }
func (d folderDest) Rename(from, to string) error            { return os.Rename(d.at(from), d.at(to)) }
func (d folderDest) Remove(name string) error                { return os.Remove(d.at(name)) }
func (d folderDest) Close() error                            { return nil }
func (d folderDest) List() ([]string, error) {
	list, err := os.ReadDir(string(d))
	var out []string
	for _, e := range list {
		if e.Type().IsRegular() {
			out = append(out, e.Name())
		}
	}
	return out, err
}

// ---- SFTP ----

type sftpDest struct {
	*sftp.Client
	dir  string
	conn *ssh.Client
	stop func() bool
}

func (d sftpDest) at(name string) string { return path.Join(d.dir, name) }
func (d sftpDest) Create(name string) (io.WriteCloser, error) {
	f, err := d.Client.OpenFile(d.at(name), os.O_CREATE|os.O_TRUNC|os.O_WRONLY)
	if err != nil {
		return nil, err
	}
	f.Chmod(0o600) // certains NAS le refusent ; le fichier est chiffré de toute façon
	return f, nil
}
func (d sftpDest) Open(name string) (io.ReadCloser, error) { return d.Client.Open(d.at(name)) }
func (d sftpDest) Rename(from, to string) error            { return d.Client.Rename(d.at(from), d.at(to)) }
func (d sftpDest) Remove(name string) error                { return d.Client.Remove(d.at(name)) }
func (d sftpDest) Close() error {
	d.stop()
	return errors.Join(d.Client.Close(), d.conn.Close())
}
func (d sftpDest) List() ([]string, error) {
	list, err := d.Client.ReadDir(path.Clean(d.dir))
	var out []string
	for _, e := range list {
		if e.Mode().IsRegular() {
			out = append(out, e.Name())
		}
	}
	return out, err
}

func sshDial(ctx context.Context, host string, port int, conf *ssh.ClientConfig) (*ssh.Client, error) {
	addr := net.JoinHostPort(host, fmt.Sprint(port))
	conn, err := (&net.Dialer{Timeout: sshTimeout}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("serveur de sauvegarde injoignable : %w", err)
	}
	conn.SetDeadline(time.Now().Add(sshTimeout))
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, conf)
	if err != nil {
		conn.Close()
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	return ssh.NewClient(c, chans, reqs), nil
}

// sshHostKey demande sa clé au serveur, sans s'identifier. L'administrateur compare ensuite son empreinte.
func sshHostKey(ctx context.Context, host string, port int) (ssh.PublicKey, error) {
	var got ssh.PublicKey
	c, err := sshDial(ctx, host, port, &ssh.ClientConfig{User: "certmanager", HostKeyAlgorithms: []string{ssh.KeyAlgoED25519,
		ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}, HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
		got = k
		return errors.New("clé relevée")
	}})
	if c != nil {
		c.Close()
	}
	if got != nil {
		return got, nil
	}
	return nil, err
}

var errHostKey = errors.New("le serveur de sauvegarde ne présente plus la même empreinte : rien n'a été envoyé. S'il a été réinstallé, enregistrez de nouveau le réglage")

func openSFTP(ctx context.Context, b *BackupSettings, password string, key ssh.Signer) (backupDest, error) {
	want, _, _, _, err := ssh.ParseAuthorizedKey([]byte(b.HostKey))
	if err != nil {
		return nil, bad("vérifiez d'abord l'empreinte du serveur de sauvegarde")
	}
	changed := false
	conf := &ssh.ClientConfig{User: b.User, HostKeyAlgorithms: []string{want.Type()}, HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
		if !bytes.Equal(k.Marshal(), want.Marshal()) {
			changed = true
			return errHostKey
		}
		return nil
	}}
	if want.Type() == ssh.KeyAlgoRSA {
		conf.HostKeyAlgorithms = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	if b.Auth == "key" {
		conf.Auth = []ssh.AuthMethod{ssh.PublicKeys(key)}
	} else {
		conf.Auth = []ssh.AuthMethod{ssh.Password(password), ssh.KeyboardInteractive(func(_, _ string, q []string, echo []bool) ([]string, error) {
			out := make([]string, len(q))
			for i := range q {
				if !echo[i] {
					out[i] = password
				}
			}
			return out, nil
		})}
	}
	conn, err := sshDial(ctx, b.Host, b.Port, conf)
	if changed {
		return nil, errHostKey
	}
	if err != nil && strings.Contains(err.Error(), "unable to authenticate") {
		return nil, fmt.Errorf("connexion refusée par le serveur de sauvegarde : vérifiez l'utilisateur et son mot de passe ou sa clé (%w)", err)
	}
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	c, err := sftp.NewClient(conn)
	if err != nil {
		stop()
		conn.Close()
		return nil, fmt.Errorf("ce serveur n'accepte pas SFTP pour cet utilisateur : %w", err)
	}
	return sftpDest{c, b.Dir, conn, stop}, nil
}

func newSSHKey() (string, error) {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	b, err := ssh.MarshalPrivateKey(k, "certmanager")
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(b)), nil
}

// ---- Repère ----

// Un fichier repère est posé au moment du réglage. Sans lui, un partage qui n'est plus monté passerait inaperçu :
// les sauvegardes iraient dans le dossier vide resté sur ce serveur.
func backupMarker(id string) string { return ".certmanager-" + id }

var errMarker = errors.New("le dossier de sauvegarde n'est plus celui du réglage, par exemple parce que le partage n'est pas monté. S'il a changé exprès, enregistrez de nouveau le réglage")

func checkMarker(d backupDest, id string) error {
	r, err := d.Open(backupMarker(id))
	if errors.Is(err, fs.ErrNotExist) {
		return errMarker
	}
	if err != nil {
		return fmt.Errorf("dossier de sauvegarde inaccessible : %w", err)
	}
	return r.Close()
}

// tryDest essaie tout ce qu'une sauvegarde fera : écrire, relire, renommer, lister et effacer, puis pose le repère.
func tryDest(d backupDest, id string) error {
	a, b := backupMarker(id)+"-essai", backupMarker(id)+"-essai2"
	write := func(name string) error {
		w, err := d.Create(name)
		if err != nil {
			return err
		}
		_, err = io.WriteString(w, "Certmanager retrouve ici son dossier de sauvegarde. Ne supprimez pas ce fichier.\n")
		return errors.Join(err, w.Close())
	}
	steps := []func() error{
		func() error { return write(a) },
		func() error { d.Remove(b); return d.Rename(a, b) },
		func() error { _, err := d.List(); return err },
		func() error { return d.Remove(b) },
		func() error { return write(backupMarker(id)) },
	}
	for _, f := range steps {
		if err := f(); err != nil {
			return fmt.Errorf("dossier de sauvegarde inutilisable : %w", err)
		}
	}
	return checkMarker(d, id)
}
