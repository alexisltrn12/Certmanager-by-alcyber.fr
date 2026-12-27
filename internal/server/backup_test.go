package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"certmanager/internal/pki"

	"filippo.io/age"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// fakeSFTP est un vrai serveur SSH et SFTP, limité à l'essentiel. Il accepte un mot de passe et une clé.
func fakeSFTP(t *testing.T, addr string, host ssh.Signer, password, authorized string) int {
	t.Helper()
	conf := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			if c.User() == "sauvegarde" && password != "" && string(p) == password {
				return nil, nil
			}
			return nil, errors.New("non")
		},
		PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if want, _, _, _, err := ssh.ParseAuthorizedKey([]byte(authorized)); err == nil && bytes.Equal(want.Marshal(), k.Marshal()) {
				return nil, nil
			}
			return nil, errors.New("non")
		},
	}
	conf.AddHostKey(host)
	l, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(c, conf)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for n := range chans {
					ch, reqs, err := n.Accept()
					if err != nil {
						return
					}
					go func() {
						for r := range reqs {
							r.Reply(r.Type == "subsystem", nil)
						}
					}()
					go func() {
						if s, err := sftp.NewServer(ch); err == nil {
							s.Serve()
						}
						ch.Close()
					}()
				}
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func testSigner(t *testing.T) ssh.Signer {
	t.Helper()
	p, err := newSSHKey()
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.ParsePrivateKey([]byte(p))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func addTestCert(t *testing.T, c *testClient, name string) {
	t.Helper()
	ca, caKey, _ := pki.NewCA("Test")
	key, _ := pki.NewKey("ecdsa")
	leaf, err := pki.Sign(ca, caKey, key.Public(), []string{name}, 90)
	if err != nil {
		t.Fatal(err)
	}
	kp, _ := pki.KeyPEM(key)
	if code, out := c.call("POST", "/api/certs/import", map[string]any{"name": name, "pem": pki.CertPEM(leaf), "key": kp}); code != 200 {
		t.Fatal(out)
	}
}

// runBackupJob exécute la tâche en attente, comme le ferait backupRun.
func (s *Server) runBackupJob(t *testing.T) *BackupState {
	t.Helper()
	select {
	case j := <-s.backup.jobs:
		s.backupDo(context.Background(), j)
	default:
		t.Fatal("aucune tâche en attente")
	}
	return s.store.View().BackupState
}

func folderInput(dir, key string) map[string]any {
	return map[string]any{"kind": "folder", "dir": dir, "hour": 2, "keep": 30, "recoveryKey": key, "confirm": testPw}
}

func newBackup(t *testing.T) (*Server, *testClient, string, string) {
	t.Helper()
	s, c := newTest(t)
	addTestCert(t, c, "www.exemple.fr")
	_, out := c.call("POST", "/api/backup/prepare", nil)
	key, _ := out["key"].(string)
	dir := t.TempDir()
	if code, out := c.call("POST", "/api/backup", folderInput(dir, key)); code != 200 {
		t.Fatal(out)
	}
	return s, c, dir, key
}

func backupsIn(t *testing.T, dir string) []string {
	t.Helper()
	list, err := folderDest(dir).List()
	if err != nil {
		t.Fatal(err)
	}
	return ownBackups(list, "certmanager-certs.exemple.fr-")
}

// Le serveur est perdu : la sauvegarde et sa clé suffisent à le remonter, agents compris.
func TestBackupRestore(t *testing.T) {
	s, c, dir, key := newBackup(t)
	secret := newSecret()
	s.store.Update(func(d *DB) error {
		d.Agents["a1"] = &Agent{ID: "a1", Name: "SRV-WEB", SecretHash: hashToken(secret)}
		return nil
	})
	st := s.runBackupJob(t)
	if st.Error != "" || st.LastOK.IsZero() || st.Certs != 0 {
		t.Fatalf("%+v", st)
	}
	names := backupsIn(t, dir)
	if len(names) != 1 || names[0] != st.Name {
		t.Fatal(names)
	}
	file := filepath.Join(dir, names[0])
	raw, _ := os.ReadFile(file)
	if !bytes.HasPrefix(raw, []byte("age-encryption.org/v1\n")) || bytes.Contains(raw, []byte("exemple")) {
		t.Error("sauvegarde non chiffrée")
	}
	if _, err := os.Stat(filepath.Join(s.cfg.DataDir, backupTmp)); err == nil {
		t.Error("dossier de travail laissé en place")
	}
	// La clé de restauration ne doit se trouver nulle part sur le serveur.
	filepath.WalkDir(s.cfg.DataDir, func(p string, e os.DirEntry, _ error) error {
		if !e.IsDir() {
			if b, _ := os.ReadFile(p); bytes.Contains(b, []byte(strings.TrimPrefix(key, "AGE-SECRET-KEY-"))) {
				t.Error("clé de restauration gardée dans", p)
			}
		}
		return nil
	})

	// Test de restauration depuis l'interface.
	if code, out := c.call("POST", "/api/backup/check", map[string]any{"key": " " + strings.ToLower(key) + "\n"}); code != 200 {
		t.Fatal(out)
	}
	if code, _ := c.call("POST", "/api/backup/run", nil); code == 200 {
		t.Error("deux tâches à la fois")
	}
	if st = s.runBackupJob(t); st.CheckErr != "" || st.Certs != 1 || st.Agents != 1 || st.Checked != names[0] {
		t.Fatalf("%+v", st)
	}

	caBefore := s.tls.caFingerprint()
	audit, _ := os.ReadFile(filepath.Join(s.cfg.DataDir, "audit.log"))
	s.Close()
	s.audit.Close()
	os.RemoveAll(s.cfg.DataDir)

	to := filepath.Join(t.TempDir(), "data")
	var out bytes.Buffer
	if err := restoreData(&out, bytes.NewReader(raw), "# Certmanager\n"+key+"\nRestaurer : certserver", to); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "1 certificat(s), 1 serveur(s)") {
		t.Error(out.String())
	}
	cfg := *s.cfg
	cfg.DataDir = to
	s2, err := New(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if s2.tls.caFingerprint() != caBefore {
		t.Error("les agents ne reconnaîtraient plus le serveur")
	}
	time.Sleep(time.Second)
	c2 := &testClient{t: t, h: s2.routes()}
	if code, out := c2.call("POST", "/api/login", map[string]any{"password": testPw}); code != 200 {
		t.Fatal(out)
	}
	s2.passEnroll()
	db := s2.store.View()
	if len(db.Certificates) != 1 || len(db.badKeys(s2.store)) != 0 || db.Agents["a1"].SecretHash != hashToken(secret) || db.Backup == nil {
		t.Error("données incomplètes")
	}
	if got, _ := os.ReadFile(filepath.Join(to, "audit.log")); len(got) == 0 || !bytes.HasPrefix(audit, got) && !bytes.HasPrefix(got, audit[:100]) {
		t.Error("journal non restauré")
	}
	// Le serveur restauré continue ses sauvegardes au même endroit.
	if code, out := c2.call("POST", "/api/backup/run", nil); code != 200 {
		t.Fatal(out)
	}
	if st := s2.runBackupJob(t); st.Error != "" {
		t.Error(st.Error)
	}

	if err := restoreData(io.Discard, bytes.NewReader(raw), key, to); err == nil || !strings.Contains(err.Error(), "n'est pas vide") {
		t.Error("restauration par-dessus des données :", err)
	}
}

// restoreData restaure les données seules, sans les fichiers de Docker Compose.
func restoreData(w io.Writer, r io.Reader, key, dir string) error {
	c, err := unpackBackup(r, key, dir, "", func(*backupContent, string) error { return nil })
	if err == nil {
		c.describe(w)
	}
	return err
}

// Le rappel de la page d'accueil se masque, et revient si la sauvegarde est réglée puis désactivée.
func TestBackupReminder(t *testing.T) {
	s, c := newTest(t)
	want := func(when string, on bool) {
		t.Helper()
		if _, out := c.call("GET", "/api/state", nil); out["backupReminder"] != on {
			t.Errorf("%s : rappel %v", when, out["backupReminder"])
		}
	}
	want("au départ", true)
	if code, out := c.call("DELETE", "/api/backup/reminder", nil); code != 200 {
		t.Fatal(out)
	}
	want("masqué", false)
	if ev := s.store.View().Events; ev[len(ev)-1].Message != "Rappel de sauvegarde masqué par l'administrateur local" {
		t.Error("journal :", ev[len(ev)-1].Message)
	}
	_, out := c.call("POST", "/api/backup/prepare", nil)
	if code, out := c.call("POST", "/api/backup", folderInput(t.TempDir(), out["key"].(string))); code != 200 {
		t.Fatal(out)
	}
	want("réglée", false)
	s.runBackupJob(t)
	c.call("DELETE", "/api/backup", nil)
	want("désactivée", true)
}

func TestBackupBadFiles(t *testing.T) {
	s, _, dir, key := newBackup(t)
	s.runBackupJob(t)
	raw, _ := os.ReadFile(filepath.Join(dir, backupsIn(t, dir)[0]))
	id, _ := parseRecoveryKey(key)
	other, _ := age.GenerateX25519Identity()

	forge := func(sign ed25519.PrivateKey, to ...age.Recipient) []byte {
		var b bytes.Buffer
		if err := s.writeBackup(context.Background(), &b, t.TempDir(), sign, to...); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	flip := func(at int) []byte { b := bytes.Clone(raw); b[at] ^= 1; return b }
	for name, x := range map[string]struct {
		b    []byte
		key  string
		want string
	}{
		"autre clé":           {raw, other.String(), "n'est pas celle"},
		"coupée":              {raw[:len(raw)-1], key, "incomplète"},
		"coupée à la moitié":  {raw[:len(raw)/2], key, "incomplète"},
		"vide":                {nil, key, "incomplète"},
		"octet changé":        {flip(len(raw) / 2), key, "incomplète"},
		"dernier octet":       {flip(len(raw) - 1), key, "incomplète"},
		"signée par un autre": {forge(signKey(other), id.Recipient()), key, "n'a pas été faite par votre serveur"},
		"clé illisible":       {raw, key[:30], "clé de restauration illisible"},
	} {
		to := filepath.Join(t.TempDir(), "data")
		err := restoreData(io.Discard, bytes.NewReader(x.b), x.key, to)
		if err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s : %v", name, err)
		}
		if list, _ := os.ReadDir(to); len(list) != 0 {
			t.Errorf("%s : fichiers laissés en place : %v", name, list)
		}
		if CheckBackup(io.Discard, bytes.NewReader(x.b), x.key) == nil {
			t.Errorf("%s : contrôle réussi", name)
		}
	}
	if err := CheckBackup(io.Discard, bytes.NewReader(forge(signKey(id), id.Recipient())), key); err != nil {
		t.Error(err)
	}
}

// Une clé privée abîmée dans la base est signalée, sans empêcher de sauvegarder le reste.
func TestBackupUnreadableKey(t *testing.T) {
	s, c, _, _ := newBackup(t)
	addTestCert(t, c, "abime.exemple.fr")
	s.store.Update(func(d *DB) error {
		for _, x := range d.Certificates {
			if x.Name == "abime.exemple.fr" {
				x.Versions[0].KeyEnc = s.store.Seal("autre", "autre")
			}
		}
		return nil
	})
	if st := s.runBackupJob(t); st.Error != "" {
		t.Error(st.Error)
	}
	if e := s.store.View().Events; !strings.HasSuffix(e[len(e)-1].Message, "pour : abime.exemple.fr") || e[len(e)-1].Level != "error" {
		t.Error(e[len(e)-1])
	}
}

// Un partage démonté laisse un dossier vide : la sauvegarde doit échouer, pas s'écrire sur le disque local.
func TestBackupUnmounted(t *testing.T) {
	s, c, dir, _ := newBackup(t)
	s.runBackupJob(t)
	os.RemoveAll(dir)
	os.Mkdir(dir, 0o700)
	for i := range 4 {
		c.call("POST", "/api/backup/run", nil)
		st := s.runBackupJob(t)
		if st.Failures != i+1 || !strings.Contains(st.Error, "pas monté") || st.LastOK.IsZero() {
			t.Fatalf("%+v", st)
		}
	}
	if list, _ := os.ReadDir(dir); len(list) != 0 {
		t.Error("écrit dans le dossier vide", list)
	}
	alerts := 0
	for _, e := range s.store.View().Events {
		if e.Level == "error" {
			alerts++
		}
	}
	if alerts != 1 {
		t.Errorf("%d alertes", alerts)
	}
}

func TestBackupSFTP(t *testing.T) {
	s, c := newTest(t)
	addTestCert(t, c, "www.exemple.fr")
	_, prep := c.call("POST", "/api/backup/prepare", nil)
	host := testSigner(t)
	port := fakeSFTP(t, "127.0.0.1:0", host, "secret du nas", prep["sshKey"].(string))
	dir := t.TempDir()
	in := map[string]any{"kind": "sftp", "host": "127.0.0.1", "port": port, "user": "sauvegarde", "auth": "password", "password": "secret du nas",
		"dir": dir, "hour": 2, "keep": 30, "recoveryKey": prep["key"], "confirm": testPw}
	save := func(want string) {
		t.Helper()
		code, out := c.call("POST", "/api/backup", in)
		msg, _ := out["error"].(string)
		if (code == 200) != (want == "") || !strings.Contains(msg, want) {
			t.Fatalf("attendu %q : %d %v", want, code, out)
		}
	}
	save("empreinte")
	_, probe := c.call("POST", "/api/backup/host", map[string]any{"host": "127.0.0.1", "port": port})
	if probe["fingerprint"] != ssh.FingerprintSHA256(host.PublicKey()) {
		t.Fatal(probe)
	}
	in["hostKey"] = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(testSigner(t).PublicKey())))
	save("même empreinte")
	in["hostKey"], in["password"] = probe["hostKey"], "faux"
	save("connexion refusée")
	in["password"], in["dir"] = "secret du nas", dir+"/absent"
	save("inutilisable")
	in["dir"] = dir
	if s.store.View().Backup != nil {
		t.Fatal("réglage enregistré malgré l'échec")
	}
	save("")
	if st := s.runBackupJob(t); st.Error != "" || len(backupsIn(t, dir)) != 1 {
		t.Fatalf("%+v", st)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, backupsIn(t, dir)[0])); CheckBackup(io.Discard, bytes.NewReader(raw), prep["key"].(string)) != nil {
		t.Error("sauvegarde illisible")
	}
	// Mot de passe laissé vide : gardé pour la même machine, jamais envoyé à une autre.
	in["password"], in["recoveryKey"], in["hour"] = "", "", 4
	time.Sleep(time.Second) // le nom d'une sauvegarde contient l'heure, à la seconde près
	save("")
	if st := s.runBackupJob(t); st.Error != "" {
		t.Fatal(st.Error)
	}
	in["host"] = "localhost"
	save("indiquez le mot de passe")
	in["host"], in["auth"] = "127.0.0.1", "key"
	time.Sleep(time.Second)
	save("")
	if st := s.runBackupJob(t); st.Error != "" {
		t.Fatal(st.Error)
	}
	if s.store.View().Backup.PassEnc != "" {
		t.Error("mot de passe inutile gardé")
	}

	_, out := c.call("GET", "/api/state", nil)
	b := out["backup"].(map[string]any)
	if b["fingerprint"] != probe["fingerprint"] || b["keyId"] != prep["keyId"] || b["passEnc"] != nil || b["signEnc"] != nil {
		t.Error(b)
	}
}

func TestBackupInput(t *testing.T) {
	s, c := newTest(t)
	_, prep := c.call("POST", "/api/backup/prepare", nil)
	key, dir := prep["key"].(string), t.TempDir()
	inside := filepath.Join(s.cfg.DataDir, "copies")
	os.Mkdir(inside, 0o700)
	link := filepath.Join(t.TempDir(), "lien")
	os.Symlink(inside, link)
	for want, change := range map[string]map[string]any{
		"mot de passe incorrect":     {"confirm": "faux"},
		"collez la clé":              {"recoveryKey": ""},
		"restauration illisible":     {"recoveryKey": "AGE-SECRET-KEY-1"},
		"dans les données":           {"dir": inside},
		"dans les données de Certma": {"dir": link},
		"chemin complet":             {"dir": "copies"},
		"n'existe pas":               {"dir": dir + "/absent"},
		"entre 0 et 23":              {"hour": 24},
		"entre 2 et":                 {"keep": 1},
		"choisissez où":              {"kind": "ftp"},
	} {
		in := folderInput(dir, key)
		for k, v := range change {
			in[k] = v
		}
		if code, out := c.call("POST", "/api/backup", in); code == 200 || !strings.Contains(out["error"].(string), want) {
			t.Errorf("%s : %d %v", want, code, out)
		}
	}
	if s.store.View().Backup != nil {
		t.Error("réglage enregistré")
	}
	if code, _ := c.call("POST", "/api/backup/run", nil); code == 200 {
		t.Error("sauvegarde sans réglage")
	}
}

func TestBackupSurplus(t *testing.T) {
	p := "certmanager-a.fr-"
	n := func(at string) string { return p + at + ".tar.gz.age" }
	list := []string{n("20260103T020000Z"), n("20260101T020000Z"), n("20260102T020000Z"), n("20260103T090000Z"), n("20251201T020000Z"), n("20260102T010000Z"),
		"photos.zip", "certmanager-b.fr-20200101T020000Z.tar.gz.age", n("20260104T020000Z") + backupPartial, p + "x.tar.gz.age"}
	got := surplus(list, p, 2)
	slices.Sort(got)
	if want := []string{n("20251201T020000Z"), n("20260101T020000Z"), n("20260102T010000Z")}; !slices.Equal(got, want) {
		t.Error(got)
	}
	if got := surplus(list, p, 10); len(got) != 1 {
		t.Error(got)
	}
}

func TestBackupNext(t *testing.T) {
	at := func(s string) time.Time { x, _ := time.ParseInLocation("02 15:04", s, time.Local); return x }
	c := &BackupSettings{Hour: 2}
	for i, x := range []struct {
		st        *BackupState
		now, want string
	}{
		{nil, "10 12:00", "10 12:00"},
		{&BackupState{LastOK: at("10 02:00")}, "10 12:00", "11 02:00"},
		{&BackupState{LastOK: at("09 12:00")}, "10 01:00", "10 02:00"},
		{&BackupState{LastOK: at("07 02:00")}, "10 12:00", "10 02:00"}, // serveur éteint : rattrapée dès le retour
		{&BackupState{LastOK: at("09 02:00"), LastTry: at("10 02:00"), Failures: 1}, "10 02:01", "10 02:05"},
		{&BackupState{LastOK: at("09 02:00"), LastTry: at("10 02:00"), Failures: 5}, "10 02:01", "10 03:00"},
		{&BackupState{LastOK: at("10 02:00"), LastTry: at("10 12:00"), Failures: 1}, "10 12:01", "10 12:05"},
		{&BackupState{LastOK: at("20 02:00")}, "10 12:00", "10 02:00"}, // horloge remise à l'heure
		{&BackupState{LastOK: at("09 02:00"), LastTry: at("20 02:00"), Failures: 1}, "10 12:00", "10 12:00"},
	} {
		if got := backupNext(c, x.st, at(x.now)); !got.Equal(at(x.want)) {
			t.Errorf("%d : %v, attendu %s", i, got, x.want)
		}
	}
}
