package server

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"filippo.io/age"
	"golang.org/x/crypto/ssh"
)

// BackupSettings est le réglage fait dans l'interface.
type BackupSettings struct {
	ID      string `json:"id"`   // nom du fichier repère dans le dossier de destination
	Kind    string `json:"kind"` // sftp | smb | folder
	Host    string `json:"host"`
	Port    int    `json:"port"`
	User    string `json:"user"`
	Auth    string `json:"auth"` // password | key
	PassEnc string `json:"passEnc"`
	HostKey string `json:"hostKey"`         // clé du serveur SFTP, vérifiée par l'administrateur
	Share   string `json:"share,omitempty"` // partage SMB, dont Dir est un sous-dossier
	Dir     string `json:"dir"`
	Hour    int    `json:"hour"`
	Keep    int    `json:"keep"` // nombre de jours de sauvegarde gardés

	// La clé de restauration, elle, n'est jamais enregistrée : ce serveur sait chiffrer une sauvegarde, pas la relire.
	Recipient string `json:"recipient"`
	SignEnc   string `json:"signEnc"`
}

// BackupState garde le résultat des derniers essais, redémarrages compris.
type BackupState struct {
	LastOK    time.Time `json:"lastOk"`
	Name      string    `json:"name"`
	Size      int64     `json:"size"`
	LastTry   time.Time `json:"lastTry"`
	Failures  int       `json:"failures"`
	Error     string    `json:"error"`
	CheckedAt time.Time `json:"checkedAt"` // dernier test de restauration avec la clé de l'administrateur
	Checked   string    `json:"checked"`
	CheckErr  string    `json:"checkErr"`
	Certs     int       `json:"certs"`
	Agents    int       `json:"agents"`
}

const (
	backupPassLabel = "backup"
	backupSignLabel = "backup-sign"
	backupSSHLabel  = "backup-ssh"
	backupTmp       = "backup-tmp"
	backupPartial   = ".partiel"
	backupTimeout   = 30 * time.Minute
	backupAlertAt   = 3 // échecs de suite avant d'alerter : une coupure de quelques minutes ne réveille personne
)

// backupJob est une sauvegarde ou, si id est donné, un test de restauration.
type backupJob struct {
	id  *age.X25519Identity
	who string
	r   *http.Request
}

type backupRunner struct {
	jobs chan backupJob

	mu      sync.Mutex
	running string // backup | check, vide au repos
	lastTry time.Time
}

func (b *backupRunner) start(job backupJob) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.running != "" {
		return false
	}
	b.running = "backup"
	if job.id != nil {
		b.running = "check"
	}
	b.jobs <- job // une place, toujours libre quand rien ne tourne
	return true
}

func (b *backupRunner) done() { b.mu.Lock(); b.running = ""; b.mu.Unlock() }

// backupNext renvoie la date de la prochaine sauvegarde.
func backupNext(c *BackupSettings, st *BackupState, now time.Time) time.Time {
	if st == nil {
		return now
	}
	slot := time.Date(now.Year(), now.Month(), now.Day(), c.Hour, 0, 0, 0, now.Location())
	if slot.After(now) {
		slot = time.Date(now.Year(), now.Month(), now.Day()-1, c.Hour, 0, 0, 0, now.Location())
	}
	next := slot
	if !st.LastOK.Before(slot) && !st.LastOK.After(now.Add(time.Hour)) { // une date future vient d'une horloge déréglée
		next = time.Date(slot.Year(), slot.Month(), slot.Day()+1, c.Hour, 0, 0, 0, now.Location())
	}
	if st.Failures > 0 {
		wait := time.Hour
		if st.Failures < backupAlertAt {
			wait = time.Duration(st.Failures) * 5 * time.Minute
		}
		if retry := st.LastTry.Add(wait); retry.After(now.Add(time.Hour)) {
			return now
		} else if !next.After(now) || retry.Before(next) {
			return retry
		}
	}
	return next
}

func (s *Server) backupRun(ctx context.Context) {
	os.RemoveAll(filepath.Join(s.cfg.DataDir, backupTmp)) // reste d'un arrêt brutal
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-s.backup.jobs:
			s.backupDo(ctx, job)
		case <-t.C:
			db, now := s.store.View(), time.Now()
			// Le second contrôle évite de tourner en boucle si la base refuse d'enregistrer le résultat.
			if db.Backup != nil && !backupNext(db.Backup, db.BackupState, now).After(now) && now.Sub(s.backup.lastTry).Abs() > time.Minute {
				s.backup.start(backupJob{})
			}
		}
	}
}

func (s *Server) backupDo(ctx context.Context, job backupJob) {
	defer s.backup.done()
	c := s.store.View().Backup
	if c == nil {
		return
	}
	jctx, cancel := context.WithTimeout(ctx, backupTimeout)
	defer cancel()
	now := time.Now().UTC()
	if job.id != nil {
		got, name, err := s.backupVerify(jctx, c, job.id)
		if ctx.Err() != nil {
			return
		}
		s.backupNote(c, func(st *BackupState) {
			if st.CheckErr = ""; err != nil {
				st.CheckErr = err.Error()
				return
			}
			st.CheckedAt, st.Checked, st.Certs, st.Agents = now, name, got.Certs, got.Agents
		})
		if err != nil {
			s.eventBy(job.r, "error", "Échec du test de restauration demandé par %s : %v", job.who, err)
		} else {
			s.eventBy(job.r, "info", "Restauration de %s testée avec succès par %s : %d certificat(s), %d serveur(s)", name, job.who, got.Certs, got.Agents)
		}
		return
	}
	s.backup.lastTry = now
	got, name, size, err := s.backupMake(jctx, c, now)
	if ctx.Err() != nil { // arrêt du serveur : la sauvegarde reprendra au prochain démarrage
		return
	}
	failures := 0
	s.backupNote(c, func(st *BackupState) {
		st.LastTry = now
		if err != nil {
			st.Failures++
			st.Error, failures = err.Error(), st.Failures
			return
		}
		st.LastOK, st.Name, st.Size, st.Failures, st.Error = now, name, size, 0, ""
	})
	if err == nil {
		s.event("info", "Sauvegarde %s envoyée et vérifiée : %d certificat(s), %d serveur(s)", name, got.Certs, got.Agents)
		if len(got.BadKeys) > 0 {
			s.event("error", "Sauvegarde faite, mais une clé privée est déjà illisible sur ce serveur pour : %s", strings.Join(got.BadKeys, ", "))
		}
		return
	}
	if db := s.store.View(); failures%24 == backupAlertAt { // puis un rappel par jour environ
		s.event("error", "Aucune sauvegarde n'a réussi depuis %d essais : %v", failures, err)
	} else if failures < backupAlertAt && db.Backup != nil {
		s.event("warn", "Sauvegarde non faite, nouvel essai à %s : %v", backupNext(db.Backup, db.BackupState, time.Now()).Local().Format("15:04"), err)
	}
}

// backupNote enregistre un résultat, sauf si le réglage a changé entre-temps.
func (s *Server) backupNote(c *BackupSettings, fn func(*BackupState)) {
	if err := s.store.Update(func(d *DB) error {
		if d.Backup == nil || *d.Backup != *c {
			return errors.New("réglage modifié pendant la sauvegarde")
		}
		if d.BackupState == nil {
			d.BackupState = &BackupState{}
		}
		fn(d.BackupState)
		return nil
	}); err != nil {
		log.Printf("sauvegarde : %v", err)
	}
}

func (s *Server) backupOpen(ctx context.Context, c *BackupSettings) (backupDest, error) {
	if c.Kind == "folder" {
		return folderDest(c.Dir), nil
	}
	if c.Kind == "smb" {
		pass, err := s.store.Unseal(c.PassEnc, backupPassLabel)
		if err != nil {
			return nil, err
		}
		return openSMB(ctx, c, pass)
	}
	var pass string
	var key ssh.Signer
	var err error
	if c.Auth == "key" {
		var p string
		if p, err = s.store.Unseal(s.store.View().BackupSSHEnc, backupSSHLabel); err == nil {
			key, err = ssh.ParsePrivateKey([]byte(p))
		}
	} else {
		pass, err = s.store.Unseal(c.PassEnc, backupPassLabel)
	}
	if err != nil {
		return nil, err
	}
	return openSFTP(ctx, c, pass, key)
}

func (s *Server) backupPrefix() string {
	return "certmanager-" + regexp.MustCompile(`[^A-Za-z0-9.-]+`).ReplaceAllString(s.cfg.Hostnames[0], "_") + "-"
}

const backupStamp = "20060102T150405Z"

// ownBackups ne garde que les sauvegardes de ce serveur, de la plus ancienne à la plus récente.
func ownBackups(names []string, prefix string) []string {
	re := regexp.MustCompile(`^` + regexp.QuoteMeta(prefix) + `\d{8}T\d{6}Z\.tar\.gz\.age$`)
	out := slices.DeleteFunc(slices.Clone(names), func(n string) bool { return !re.MatchString(n) })
	slices.Sort(out)
	return out
}

// surplus choisit les sauvegardes à effacer : on garde la dernière de chaque jour, sur les keep derniers jours sauvegardés,
// et toutes celles du jour le plus récent. Une sauvegarde manuelle ne remplace donc pas tout de suite celle du matin.
// Seul leur nombre compte : une horloge déréglée ou une longue panne n'efface donc rien de plus.
func surplus(names []string, prefix string, keep int) []string {
	var out []string
	day, days := "", 0
	for _, n := range slices.Backward(ownBackups(names, prefix)) {
		if d := strings.TrimPrefix(n, prefix)[:8]; d != day {
			day = d
			days++
			if days <= keep {
				continue
			}
		} else if days == 1 {
			continue
		}
		out = append(out, n)
	}
	return out
}

// backupMake fait une sauvegarde, l'envoie, puis la relit à destination et la contrôle avant d'effacer les plus anciennes.
func (s *Server) backupMake(ctx context.Context, c *BackupSettings, now time.Time) (got *backupContent, name string, size int64, err error) {
	fail := func(err error) (*backupContent, string, int64, error) { return nil, "", 0, err }
	d, err := s.backupOpen(ctx, c)
	if err != nil {
		return fail(err)
	}
	defer d.Close()
	if err := checkMarker(d, c.ID); err != nil {
		return fail(err)
	}
	tmp, clean, err := s.backupDir()
	if err != nil {
		return fail(err)
	}
	defer clean()
	to, err := age.ParseX25519Recipient(c.Recipient)
	if err != nil {
		return fail(err)
	}
	seed, err := s.store.Unseal(c.SignEnc, backupSignLabel)
	if err != nil {
		return fail(err)
	}
	b, err := base64.StdEncoding.DecodeString(seed)
	if err != nil || len(b) != ed25519.PrivateKeySize {
		return fail(errors.New("secret chiffré illisible"))
	}
	sign := ed25519.PrivateKey(b)
	// Cette clé ne sert qu'à relire la sauvegarde juste après l'envoi. Elle disparaît avec cette fonction.
	once, err := age.GenerateX25519Identity()
	if err != nil {
		return fail(err)
	}
	f, err := os.OpenFile(filepath.Join(tmp, "envoi.age"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return fail(err)
	}
	defer f.Close()
	if err := s.writeBackup(ctx, f, tmp, sign, to, once.Recipient()); err != nil {
		return fail(err)
	}
	st, err := f.Stat()
	if err != nil {
		return fail(err)
	}
	prefix := s.backupPrefix()
	name = prefix + now.Format(backupStamp) + ".tar.gz.age"
	part := name + backupPartial
	if err := copyTo(d, part, f); err != nil {
		d.Remove(part)
		return fail(fmt.Errorf("envoi de la sauvegarde interrompu : %w", err))
	}
	if got, err = readFrom(d, part, once, sign.Public().(ed25519.PublicKey), tmp); err != nil {
		d.Remove(part)
		return fail(fmt.Errorf("la sauvegarde relue à destination n'est pas bonne : %w", err))
	}
	if err := d.Rename(part, name); err != nil {
		d.Remove(part)
		return fail(fmt.Errorf("envoi de la sauvegarde interrompu : %w", err))
	}
	list, err := d.List()
	if err == nil && !slices.Contains(list, name) {
		return fail(errors.New("la sauvegarde n'apparaît pas à destination après l'envoi"))
	}
	for _, n := range list {
		if strings.HasPrefix(n, prefix) && strings.HasSuffix(n, ".age"+backupPartial) {
			d.Remove(n) // envoi coupé un autre jour
		}
	}
	for _, n := range surplus(list, prefix, c.Keep) {
		err = errors.Join(err, d.Remove(n))
	}
	if err != nil {
		s.event("warn", "Anciennes sauvegardes non effacées : %v", err)
	}
	return got, name, st.Size(), nil
}

func copyTo(d backupDest, name string, f *os.File) error {
	if _, err := f.Seek(0, 0); err != nil {
		return err
	}
	w, err := d.Create(name)
	if err != nil {
		return err
	}
	_, err = f.WriteTo(w)
	return errors.Join(err, w.Close())
}

func readFrom(d backupDest, name string, id age.Identity, pub ed25519.PublicKey, tmp string) (*backupContent, error) {
	r, err := d.Open(name)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return readBackup(r, id, pub, tmp, false)
}

// backupVerify refait une restauration de la dernière sauvegarde, avec la clé de l'administrateur, sans toucher aux données.
func (s *Server) backupVerify(ctx context.Context, c *BackupSettings, id *age.X25519Identity) (*backupContent, string, error) {
	d, err := s.backupOpen(ctx, c)
	if err != nil {
		return nil, "", err
	}
	defer d.Close()
	if err := checkMarker(d, c.ID); err != nil {
		return nil, "", err
	}
	list, err := d.List()
	if err != nil {
		return nil, "", fmt.Errorf("dossier de sauvegarde inaccessible : %w", err)
	}
	own := ownBackups(list, s.backupPrefix())
	if len(own) == 0 {
		return nil, "", errors.New("aucune sauvegarde de ce serveur dans le dossier de destination")
	}
	tmp, clean, err := s.backupDir()
	if err != nil {
		return nil, "", err
	}
	defer clean()
	name := own[len(own)-1]
	got, err := readFrom(d, name, id, signKey(id).Public().(ed25519.PublicKey), tmp)
	if err == nil && len(got.BadKeys) > 0 {
		err = fmt.Errorf("clé privée illisible pour : %s", strings.Join(got.BadKeys, ", "))
	}
	return got, name, err
}

// backupDir crée un dossier de travail vide, dans le dossier de données : /tmp peut être trop petit.
func (s *Server) backupDir() (string, func(), error) {
	tmp := filepath.Join(s.cfg.DataDir, backupTmp)
	clean := func() { os.RemoveAll(tmp) }
	clean()
	return tmp, clean, os.Mkdir(tmp, 0o700)
}

// ---- Réglage dans l'interface ----

type backupView struct {
	Kind        string       `json:"kind"`
	Host        string       `json:"host"`
	Port        int          `json:"port"`
	User        string       `json:"user"`
	Auth        string       `json:"auth"`
	HostKey     string       `json:"hostKey"`
	Fingerprint string       `json:"fingerprint"`
	Dir         string       `json:"dir"`
	Where       string       `json:"where"`
	Hour        int          `json:"hour"`
	Keep        int          `json:"keep"`
	KeyID       string       `json:"keyId"`
	State       *BackupState `json:"state"`
	Running     string       `json:"running"`
	Next        time.Time    `json:"next"`
	Compose     string       `json:"compose"` // yes | shared | no ; vide sans Docker
}

// recoveryID est un nom court pour la clé de restauration, affiché dans l'interface et dans le fichier téléchargé.
func recoveryID(recipient string) string { return strings.ToUpper(hashToken(recipient)[:8]) }

func (s *Server) backupView(db *DB, now time.Time) *backupView {
	c := db.Backup
	if c == nil {
		return nil
	}
	v := &backupView{c.Kind, c.Host, c.Port, c.User, c.Auth, c.HostKey, "", c.Dir, c.where(), c.Hour, c.Keep, recoveryID(c.Recipient), db.BackupState, "", backupNext(c, db.BackupState, now), ""}
	if k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(c.HostKey)); err == nil {
		v.Fingerprint = ssh.FingerprintSHA256(k)
	}
	if x := s.composeCopy(); s.cfg.Trial {
	} else if x != nil && x.Shared {
		v.Compose = "shared"
	} else if x != nil {
		v.Compose = "yes"
	} else if inDocker() {
		v.Compose = "no"
	}
	s.backup.mu.Lock()
	v.Running = s.backup.running
	s.backup.mu.Unlock()
	return v
}

// backupPrepare propose une clé de restauration, que ce serveur oublie aussitôt, et donne sa clé SSH publique.
func (s *Server) backupPrepare(http.ResponseWriter, *http.Request) (any, error) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		return nil, err
	}
	if s.store.View().BackupSSHEnc == "" {
		k, err := newSSHKey()
		if err != nil {
			return nil, err
		}
		if err := s.store.Update(func(d *DB) error {
			if d.BackupSSHEnc == "" {
				d.BackupSSHEnc = s.store.Seal(k, backupSSHLabel)
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	p, err := s.store.Unseal(s.store.View().BackupSSHEnc, backupSSHLabel)
	if err != nil {
		return nil, err
	}
	k, err := ssh.ParsePrivateKey([]byte(p))
	if err != nil {
		return nil, err
	}
	return map[string]string{"key": id.String(), "keyId": recoveryID(id.Recipient().String()),
		"sshKey": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.PublicKey()))) + " certmanager"}, nil
}

func (s *Server) backupHost(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Host string
		Port int
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	in.Host = strings.TrimSpace(in.Host)
	if err := checkSFTPAddr(in.Host, in.Port); err != nil {
		return nil, err
	}
	k, err := sshHostKey(r.Context(), in.Host, in.Port)
	if err != nil {
		return nil, err
	}
	return map[string]string{"hostKey": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))), "fingerprint": ssh.FingerprintSHA256(k), "file": hostKeyFile(k)}, nil
}

// hostKeyFile est l'emplacement habituel de cette clé, pour lire son empreinte sur la machine elle-même.
func hostKeyFile(k ssh.PublicKey) string {
	kind := "rsa"
	if strings.HasPrefix(k.Type(), "ecdsa-") {
		kind = "ecdsa"
	} else if k.Type() == ssh.KeyAlgoED25519 {
		kind = "ed25519"
	}
	return "/etc/ssh/ssh_host_" + kind + "_key.pub"
}

func checkSFTPAddr(host string, port int) error {
	if !validHost(host) {
		return bad("indiquez le nom ou l'adresse du serveur de sauvegarde, sans « sftp:// » ni port")
	}
	if port < 1 || port > 65535 {
		return bad("le port doit être compris entre 1 et 65535")
	}
	return nil
}

// backupSave essaie la destination, puis n'enregistre le réglage que si tout y est possible. La première sauvegarde suit aussitôt.
func (s *Server) backupSave(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Kind, Host, User, Auth, Password, HostKey, Address, Dir, RecoveryKey, Confirm string
		Port, Hour, Keep                                                              int
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	old := s.store.View().Backup
	c := &BackupSettings{ID: newID(), Kind: in.Kind, Dir: strings.TrimSpace(in.Dir), Hour: in.Hour, Keep: in.Keep}
	if old != nil {
		c.ID, c.Recipient, c.SignEnc = old.ID, old.Recipient, old.SignEnc
	}
	if in.Hour < 0 || in.Hour > 23 {
		return nil, bad("l'heure doit être comprise entre 0 et 23")
	}
	if in.Keep < 2 || in.Keep > 3650 {
		return nil, bad("gardez entre 2 et 3650 jours de sauvegarde")
	}
	if c.Dir == "" && c.Kind != "smb" {
		return nil, bad("indiquez le dossier de sauvegarde")
	}
	switch in.Kind {
	case "sftp":
		c.Host, c.Port, c.User, c.Auth, c.HostKey = strings.TrimSpace(in.Host), in.Port, strings.TrimSpace(in.User), in.Auth, in.HostKey
		if err := checkSFTPAddr(c.Host, c.Port); err != nil {
			return nil, err
		}
		if c.User == "" || c.Auth != "password" && c.Auth != "key" {
			return nil, bad("indiquez l'utilisateur et sa façon de se connecter")
		}
	case "smb":
		var err error
		if c.Host, c.Port, c.Share, c.Dir, err = parseShare(in.Address); err != nil {
			return nil, err
		}
		if c.User, c.Auth = strings.TrimSpace(in.User), "password"; c.User == "" {
			return nil, bad("indiquez l'utilisateur du partage")
		}
	case "folder":
		if err := s.checkFolder(c.Dir); err != nil {
			return nil, err
		}
	default:
		return nil, bad("choisissez où envoyer les sauvegardes")
	}
	if in.RecoveryKey == "" && old == nil {
		return nil, bad("collez la clé de restauration pour prouver que vous l'avez gardée")
	}
	// Avec ces sauvegardes et leur clé, on a toutes les clés privées : c'est aussi sensible qu'un export.
	if err := s.confirm(r, in.Confirm); err != nil {
		return nil, err
	}
	if in.RecoveryKey != "" {
		id, err := parseRecoveryKey(in.RecoveryKey)
		if err != nil {
			return nil, err
		}
		if rec := id.Recipient().String(); rec != c.Recipient {
			c.Recipient, c.SignEnc = rec, s.store.Seal(base64.StdEncoding.EncodeToString(signKey(id)), backupSignLabel)
		}
	}
	if c.Auth == "password" {
		switch {
		case in.Password != "":
			c.PassEnc = s.store.Seal(in.Password, backupPassLabel)
		// Le mot de passe enregistré n'est jamais envoyé à une autre machine que la sienne.
		case old != nil && old.PassEnc != "" && old.Kind == c.Kind && old.Host == c.Host && old.Port == c.Port && old.User == c.User && old.HostKey == c.HostKey:
			c.PassEnc = old.PassEnc
		default:
			return nil, bad("indiquez le mot de passe du serveur de sauvegarde")
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	d, err := s.backupOpen(ctx, c)
	if err == nil {
		err = tryDest(d, c.ID)
		d.Close()
	}
	if err != nil {
		return nil, bad("Rien n'a été enregistré, l'essai a échoué : %v", err)
	}
	if err := s.store.Update(func(d *DB) error {
		if o := d.Backup; o == nil || o.where() != c.where() || o.Recipient != c.Recipient {
			d.BackupState = nil // les résultats de l'ancienne destination ne disent rien de la nouvelle
		}
		d.Backup, d.BackupQuiet = c, false // si elle est désactivée un jour, le rappel revient
		return nil
	}); err != nil {
		return nil, err
	}
	s.eventBy(r, "warn", "Sauvegarde automatique vers %s réglée par %s", c.where(), s.who(r))
	if old != nil && old.Recipient != c.Recipient {
		s.eventBy(r, "warn", "Nouvelle clé de restauration %s choisie par %s : gardez aussi l'ancienne, nécessaire pour les sauvegardes déjà faites", recoveryID(c.Recipient), s.who(r))
	}
	s.backup.start(backupJob{})
	return nil, nil
}

func (c *BackupSettings) where() string {
	if c.Kind == "smb" {
		host := c.Host
		if c.Port != 445 {
			host = net.JoinHostPort(host, strconv.Itoa(c.Port))
		}
		return strings.TrimSuffix(`\\`+host+`\`+c.Share+`\`+c.Dir, `\`)
	}
	if c.Kind == "folder" {
		return c.Dir
	}
	return c.Host + ":" + c.Dir
}

// checkFolder refuse un dossier qui disparaîtrait avec les données qu'il protège.
func (s *Server) checkFolder(dir string) error {
	if !filepath.IsAbs(dir) {
		return bad("indiquez le chemin complet du dossier")
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return bad("ce dossier n'existe pas pour Certmanager. Avec Docker, ajoutez-le d'abord dans « volumes » (compose.yaml)")
	}
	data, err := filepath.EvalSymlinks(s.cfg.DataDir)
	if err != nil {
		return err
	}
	if rel, err := filepath.Rel(data, real); err == nil && filepath.IsLocal(rel) {
		return bad("ce dossier est dans les données de Certmanager : il serait perdu avec elles")
	}
	return nil
}

func (s *Server) backupDelete(_ http.ResponseWriter, r *http.Request) (any, error) {
	if s.store.View().Backup == nil {
		return nil, nil
	}
	if err := s.store.Update(func(d *DB) error { d.Backup, d.BackupState = nil, nil; return nil }); err != nil {
		return nil, err
	}
	s.eventBy(r, "warn", "Sauvegarde automatique désactivée par %s", s.who(r))
	return nil, nil
}

// backupReminderHide masque le rappel de la page d'accueil, pour tous les administrateurs.
func (s *Server) backupReminderHide(_ http.ResponseWriter, r *http.Request) (any, error) {
	if db := s.store.View(); db.BackupQuiet || db.Backup != nil {
		return nil, nil
	}
	if err := s.store.Update(func(d *DB) error { d.BackupQuiet = true; return nil }); err != nil {
		return nil, err
	}
	s.eventBy(r, "warn", "Rappel de sauvegarde masqué par %s", s.who(r))
	return nil, nil
}

func (s *Server) backupQueue(job backupJob) (any, error) {
	if s.store.View().Backup == nil {
		return nil, bad("la sauvegarde automatique n'est pas réglée")
	}
	if !s.backup.start(job) {
		return nil, bad("une sauvegarde ou un test est déjà en cours")
	}
	return nil, nil
}

func (s *Server) backupNow(http.ResponseWriter, *http.Request) (any, error) {
	return s.backupQueue(backupJob{})
}

func (s *Server) backupCheck(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct{ Key string }
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	id, err := parseRecoveryKey(in.Key)
	if err != nil {
		return nil, err
	}
	return s.backupQueue(backupJob{id: id, who: s.who(r), r: r})
}
