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
	"strconv"
	"strings"
	"time"

	"github.com/hirochachacha/go-smb2"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// backupDest est le dossier où vont les sauvegardes, sur un partage monté ou sur une machine jointe en SFTP ou en SMB.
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

// ---- Partage Windows ou Samba ----

type smbDest struct {
	*smb2.Share
	dir     string
	session *smb2.Session
	conn    net.Conn
	stop    func() bool
}

func (d smbDest) at(name string) string { return strings.TrimPrefix(d.dir+`\`+name, `\`) }
func (d smbDest) Create(name string) (io.WriteCloser, error) {
	return d.Share.OpenFile(d.at(name), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
}
func (d smbDest) Open(name string) (io.ReadCloser, error) { return d.Share.Open(d.at(name)) }
func (d smbDest) Rename(from, to string) error            { return d.Share.Rename(d.at(from), d.at(to)) }
func (d smbDest) Remove(name string) error                { return d.Share.Remove(d.at(name)) }
func (d smbDest) Close() error {
	defer d.stop()
	return errors.Join(d.Share.Umount(), d.session.Logoff(), ignoreClosed(d.conn.Close()))
}
func (d smbDest) List() (out []string, err error) {
	// La bibliothèque SMB plante sur une réponse mal formée : ce n'est qu'une sauvegarde ratée, pas l'arrêt du serveur.
	defer func() {
		if recover() != nil {
			out, err = nil, errors.New("le partage a envoyé une réponse illisible")
		}
	}()
	list, err := d.Share.ReadDir(d.dir)
	for _, e := range list {
		if e.Mode().IsRegular() {
			out = append(out, e.Name())
		}
	}
	return out, err
}

func ignoreClosed(err error) error {
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// parseShare lit \\nas\partage\dossier, //nas/partage/dossier ou smb://nas/partage/dossier.
func parseShare(addr string) (host string, port int, share, dir string, err error) {
	addr = strings.TrimSpace(addr)
	if len(addr) > 6 && strings.EqualFold(addr[:6], "smb://") {
		addr = addr[4:]
	}
	addr = strings.ReplaceAll(addr, `\`, "/")
	parts := strings.FieldsFunc(addr, func(r rune) bool { return r == '/' })
	errAddr := bad(`écrivez l'adresse du partage ainsi : \\serveur\partage\dossier`)
	if !strings.HasPrefix(addr, "//") || len(parts) < 2 {
		return "", 0, "", "", errAddr
	}
	host, port = parts[0], 445
	if h, p, e := net.SplitHostPort(host); e == nil {
		if port, e = strconv.Atoi(p); e != nil {
			return "", 0, "", "", errAddr
		}
		host = h
	}
	for _, x := range parts[1:] {
		if x == "." || x == ".." || strings.ContainsAny(x, "\r\n\x00:*?\"<>|") {
			return "", 0, "", "", errAddr
		}
	}
	if !validHost(host) || port < 1 || port > 65535 {
		return "", 0, "", "", errAddr
	}
	return host, port, parts[1], strings.Join(parts[2:], `\`), nil
}

func openSMB(ctx context.Context, b *BackupSettings, password string) (backupDest, error) {
	conn, err := (&net.Dialer{Timeout: sshTimeout}).DialContext(ctx, "tcp", net.JoinHostPort(b.Host, strconv.Itoa(b.Port)))
	if err != nil {
		return nil, fmt.Errorf("serveur de sauvegarde injoignable : %w", err)
	}
	// Sans signature, une machine placée au milieu pourrait modifier les échanges.
	who := &smb2.NTLMInitiator{User: b.User, Password: password}
	if dom, user, ok := strings.Cut(b.User, `\`); ok {
		who.Domain, who.User = dom, user
	}
	conn.SetDeadline(time.Now().Add(sshTimeout))
	session, err := (&smb2.Dialer{Negotiator: smb2.Negotiator{RequireMessageSigning: true}, Initiator: who}).DialContext(ctx, conn)
	if err != nil {
		conn.Close()
		return nil, smbError(err)
	}
	share, err := session.Mount(b.Share)
	if err != nil {
		session.Logoff()
		conn.Close()
		return nil, smbError(err)
	}
	conn.SetDeadline(time.Time{})
	d := smbDest{share.WithContext(ctx), b.Dir, session, conn, context.AfterFunc(ctx, func() { conn.Close() })}
	if b.Dir != "" {
		if st, err := d.Share.Stat(b.Dir); errors.Is(err, fs.ErrNotExist) || err == nil && !st.IsDir() {
			d.Close()
			return nil, fmt.Errorf("le dossier %s n'existe pas dans ce partage : créez-le d'abord", b.Dir)
		} else if err != nil {
			d.Close()
			return nil, smbError(err)
		}
	}
	return d, nil
}

// smbError traduit les refus les plus courants, donnés par leur code Windows.
func smbError(err error) error {
	var r *smb2.ResponseError
	if errors.As(err, &r) {
		switch r.Code {
		case 0xC000006D, 0xC0000064, 0xC000006A: // LOGON_FAILURE, NO_SUCH_USER, WRONG_PASSWORD
			return errors.New("le partage refuse cet utilisateur ou ce mot de passe. Pour un compte de domaine, écrivez DOMAINE\\utilisateur")
		case 0xC0000234, 0xC0000072, 0xC0000071, 0xC0000224: // verrouillé, désactivé, mot de passe expiré ou à changer
			return errors.New("ce compte est verrouillé, désactivé, ou son mot de passe a expiré")
		case 0xC00000CC, 0xC00000C9: // BAD_NETWORK_NAME, NETWORK_NAME_DELETED
			return errors.New("ce partage n'existe pas sur ce serveur")
		}
	}
	if errors.Is(err, fs.ErrPermission) {
		return errors.New("cet utilisateur n'a pas le droit d'ouvrir ce partage")
	}
	return fmt.Errorf("connexion au partage impossible : %w", err)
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
