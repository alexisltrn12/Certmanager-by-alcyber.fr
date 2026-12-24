package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// ErrNoTerminal : personne ne peut répondre.
var ErrNoTerminal = errors.New("lancez cette commande dans un terminal")

// Terminal pose une question à la personne qui restaure. secret masque la réponse.
type Terminal interface {
	Ask(question string, secret bool) (string, error)
}

const backupSuffix = ".tar.gz.age"

// RemoteBackup dit si from désigne une autre machine, et non un fichier ou un dossier d'ici.
func RemoteBackup(from string) bool {
	for _, p := range []string{`\\`, "//", "smb://", "sftp://"} {
		if len(from) > len(p) && strings.EqualFold(from[:len(p)], p) {
			return true
		}
	}
	return false
}

// FetchBackup copie dans dest la sauvegarde désignée par from : un fichier, un dossier, un partage Windows ou une adresse
// sftp://. Dans un dossier, la personne choisit ; la plus récente est proposée.
func FetchBackup(ctx context.Context, w io.Writer, t Terminal, from, dest string) error {
	d, name, err := openSource(ctx, w, t, strings.TrimSpace(from))
	if err != nil {
		return err
	}
	defer d.Close()
	if name == "" {
		if name, err = chooseBackup(w, t, d); err != nil {
			return err
		}
	}
	r, err := d.Open(name)
	if err != nil {
		return fmt.Errorf("%s : %w", name, err)
	}
	defer r.Close()
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, r)
	if err = errors.Join(err, f.Close()); err != nil {
		os.Remove(dest)
		return fmt.Errorf("copie de %s interrompue : %w", name, err)
	}
	return nil
}

// openSource renvoie aussi le nom du fichier, s'il est déjà dans l'adresse.
func openSource(ctx context.Context, w io.Writer, t Terminal, from string) (backupDest, string, error) {
	if !RemoteBackup(from) {
		st, err := os.Stat(from)
		if err != nil {
			return nil, "", err
		}
		if st.IsDir() {
			return folderDest(from), "", nil
		}
		return folderDest(filepath.Dir(from)), filepath.Base(from), nil
	}
	c, name, err := parseSource(from)
	if err != nil {
		return nil, "", err
	}
	if c.Kind == "sftp" {
		k, err := sshHostKey(ctx, c.Host, c.Port)
		if err != nil {
			return nil, "", err
		}
		fmt.Fprintf(w, "Empreinte de %s : %s\nPour la vérifier, sur cette machine : ssh-keygen -lf %s\n", c.Host, ssh.FingerprintSHA256(k), hostKeyFile(k))
		a, err := t.Ask("Est-ce la bonne ? [o/N] ", false)
		if err != nil {
			return nil, "", err
		}
		if a = strings.ToLower(a); a != "o" && a != "oui" && a != "y" {
			return nil, "", errors.New("empreinte refusée : rien n'a été envoyé")
		}
		c.HostKey = string(ssh.MarshalAuthorizedKey(k))
	}
	who := c.User
	for try := 1; ; try++ {
		if who == "" {
			if c.User, err = t.Ask("Utilisateur : ", false); err != nil {
				return nil, "", err
			}
		}
		pass, err := t.Ask("Mot de passe de "+c.User+" (il ne s'affiche pas) : ", true)
		if err != nil {
			return nil, "", err
		}
		var d backupDest
		if c.Kind == "smb" {
			d, err = openSMB(ctx, c, pass)
		} else {
			d, err = openSFTP(ctx, c, pass, nil)
		}
		if err == nil || try == 3 {
			return d, name, err
		}
		fmt.Fprintf(w, "%v\n", err)
	}
}

// parseSource lit \\serveur\partage\dossier ou sftp://utilisateur@serveur:port/dossier, avec ou sans nom de fichier.
func parseSource(from string) (*BackupSettings, string, error) {
	c := &BackupSettings{Kind: "smb", Auth: "password"}
	name := ""
	if strings.HasPrefix(strings.ToLower(from), "sftp://") {
		u, err := url.Parse(from)
		if err != nil || u.Path == "" {
			return nil, "", errors.New("écrivez l'adresse ainsi : sftp://utilisateur@serveur/dossier")
		}
		c.Kind, c.Host, c.Port, c.User, c.Dir = "sftp", u.Hostname(), 22, u.User.Username(), u.Path
		if p := u.Port(); p != "" {
			c.Port, _ = strconv.Atoi(p)
		}
		if err := checkSFTPAddr(c.Host, c.Port); err != nil {
			return nil, "", err
		}
		if strings.HasSuffix(c.Dir, backupSuffix) {
			c.Dir, name = path.Dir(c.Dir), path.Base(c.Dir)
		}
		return c, name, nil
	}
	var err error
	if c.Host, c.Port, c.Share, c.Dir, err = parseShare(from); err != nil {
		return nil, "", err
	}
	if strings.HasSuffix(c.Dir, backupSuffix) {
		i := strings.LastIndex(c.Dir, `\`)
		c.Dir, name = c.Dir[:max(i, 0)], c.Dir[i+1:]
	}
	return c, name, nil
}

var backupName = regexp.MustCompile(`^certmanager-(.+)-(\d{8}T\d{6}Z)\.tar\.gz\.age$`)

// chooseBackup présente les sauvegardes d'un dossier, de la plus récente à la plus ancienne.
func chooseBackup(w io.Writer, t Terminal, d backupDest) (string, error) {
	names, err := d.List()
	if err != nil {
		return "", fmt.Errorf("dossier de sauvegarde inaccessible : %w", err)
	}
	type item struct{ name, host, stamp string }
	var list []item
	hosts := map[string]bool{}
	for _, n := range names {
		if m := backupName.FindStringSubmatch(n); m != nil {
			list = append(list, item{n, m[1], m[2]})
			hosts[m[1]] = true
		}
	}
	if len(list) == 0 {
		return "", errors.New("aucune sauvegarde de Certmanager dans ce dossier")
	}
	slices.SortFunc(list, func(a, b item) int { return strings.Compare(b.stamp, a.stamp) })
	const most = 15
	label := func(x item) string {
		at, _ := time.Parse(backupStamp, x.stamp)
		return fmt.Sprintf("%s, serveur %s", at.Local().Format("02/01/2006 à 15:04"), x.host)
	}
	if len(list) > 1 {
		fmt.Fprintln(w, "Sauvegardes trouvées :")
		for i, x := range list[:min(len(list), most)] {
			fmt.Fprintf(w, "  %2d. %s\n", i+1, label(x))
		}
		if len(list) > most {
			fmt.Fprintf(w, "  et %d plus anciennes : pour l'une d'elles, donnez l'adresse complète du fichier.\n", len(list)-most)
		}
	}
	n := 1
	for len(list) > 1 {
		a, err := t.Ask("Laquelle ? Son numéro, ou Entrée pour la plus récente : ", false)
		if errors.Is(err, ErrNoTerminal) && len(hosts) == 1 {
			break
		}
		if err != nil {
			return "", err
		}
		if a == "" {
			break
		}
		if n, err = strconv.Atoi(a); err == nil && n >= 1 && n <= min(len(list), most) {
			break
		}
		n = 1
	}
	fmt.Fprintf(w, "Sauvegarde choisie : %s\n", label(list[n-1]))
	return list[n-1].name, nil
}
