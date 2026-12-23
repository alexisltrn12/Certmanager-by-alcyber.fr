package server

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// legacyDir prépare un dossier de données tel que la 1.7 le laissait.
func legacyDir(t *testing.T) (string, *DB) {
	t.Helper()
	dir := t.TempDir()
	key := &Store{}
	if err := key.loadKey(dir, true); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Round(0)
	db := &DB{
		AdminHash: "hash",
		Certificates: map[string]*Certificate{"c1": {ID: "c1", Name: "site", Domains: []string{"a.exemple.fr"}, CreatedAt: now,
			Versions: []Version{{ID: "v1", KeyEnc: key.Seal("ancienne", "key:v1")}, {ID: "v2", KeyEnc: key.Seal("clé <privée> & co", "key:v2")}}}},
		Agents:      map[string]*Agent{"a1": {ID: "a1", Name: "web", SecretHash: "s"}},
		Deployments: map[string]*Deployment{"d1": {ID: "d1", CertID: "c1", AgentID: "a1", Params: map[string]string{"cert": "/etc/x"}}},
		Tokens:      []Token{{"t2", now}, {"t1", now}},
		ACMEKeys:    map[string]string{"le": key.Seal("acme", "acme:le")},
		Issuers:     []ManagedIssuer{{Name: "Cloudflare"}},
		Mail:        &MailSettings{},
		PFXPassEnc:  "pfx",
	}
	for range 12 { // au-delà de 9, un tri par texte se tromperait
		db.Events = append(db.Events, Event{At: now, Level: "info", Message: "m" + strings.Repeat("x", len(db.Events))})
	}
	write := func(name string, v any) {
		b, _ := json.Marshal(v)
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(legacyFile, db)
	write(legacyDisco, discoveryData{Requests: map[string]int{"a1": 4}, Agents: map[string]*discoveryReport{"a1": {Request: 4}}, Scan: &networkTargets{Ports: []int{443}}})
	return dir, db
}

func exists(dir, name string) bool {
	_, err := os.Stat(filepath.Join(dir, name))
	return err == nil
}

func TestImportJSON(t *testing.T) {
	dir, want := legacyDir(t)
	before, _ := os.ReadFile(filepath.Join(dir, legacyFile))
	for i := range 2 { // la seconde ouverture ne lit plus que la base
		s, err := OpenStore(dir)
		if err != nil {
			t.Fatal(err)
		}
		got := s.View()
		numberEvents(want)
		a, _ := want.rows()
		b, _ := got.rows()
		if !reflect.DeepEqual(a, b) || !reflect.DeepEqual(want.Events, got.Events) {
			t.Errorf("ouverture %d : données différentes\n%v\n%v", i, a, b)
		}
		if p, err := s.Unseal(got.Certificates["c1"].Current().KeyEnc, "key:v2"); err != nil || p != "clé <privée> & co" {
			t.Error("clé privée illisible", err)
		}
		d := openDiscovery(s.conn)
		if d.request("a1") != 5 || d.data.Agents["a1"] == nil || d.data.Scan == nil {
			t.Error("inventaire non repris")
		}
		s.Close()
	}
	after, _ := os.ReadFile(filepath.Join(dir, legacyFile+importedExt))
	if string(before) != string(after) || exists(dir, legacyFile) || exists(dir, legacyDisco) {
		t.Error("l'ancien fichier doit être conservé tel quel, sous un autre nom")
	}
	if st, _ := os.Stat(filepath.Join(dir, dbFile)); st.Mode().Perm() != 0o600 {
		t.Errorf("droits de la base : %v", st.Mode())
	}
	// Un ancien fichier différent revient (retour à la 1.7, puis nouvelle mise à jour) : on ne choisit pas à sa place.
	os.WriteFile(filepath.Join(dir, legacyFile), []byte(`{"adminHash":"x"}`), 0o600)
	if _, err := OpenStore(dir); err == nil || !exists(dir, legacyFile) {
		t.Error("deux jeux de données différents : le démarrage doit être refusé")
	}
}

func TestImportRefused(t *testing.T) {
	for name, breakIt := range map[string]func(string){
		"clé absente":       func(dir string) { os.Remove(filepath.Join(dir, "master.key")) },
		"mauvaise clé":      func(string) { t.Setenv("CERTMANAGER_MASTER_KEY", strings.Repeat("A", 43)+"=") },
		"fichier illisible": func(dir string) { os.WriteFile(filepath.Join(dir, legacyFile), []byte("{"), 0o600) },
	} {
		dir, _ := legacyDir(t)
		key, _ := os.ReadFile(filepath.Join(dir, "master.key"))
		good, _ := os.ReadFile(filepath.Join(dir, legacyFile))
		breakIt(dir)
		if s, err := OpenStore(dir); err == nil {
			s.Close()
			t.Errorf("%s : démarrage accepté", name)
		}
		os.Unsetenv("CERTMANAGER_MASTER_KEY")
		if !exists(dir, legacyFile) {
			t.Errorf("%s : l'ancien fichier a été déplacé", name)
		}
		// Une fois le problème réglé, la reprise doit fonctionner.
		os.WriteFile(filepath.Join(dir, "master.key"), key, 0o600)
		os.WriteFile(filepath.Join(dir, legacyFile), good, 0o600)
		s, err := OpenStore(dir)
		if err != nil || s.View().Certificates["c1"] == nil {
			t.Fatalf("%s : reprise impossible ensuite : %v", name, err)
		}
		s.Close()
	}
}

func TestDatabaseGuards(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("CERTMANAGER_MASTER_KEY", strings.Repeat("A", 43)+"=")
	s.Close()
	if _, err := OpenStore(dir); err == nil {
		t.Error("une autre clé maîtresse doit être refusée")
	}
	os.Unsetenv("CERTMANAGER_MASTER_KEY")
	if s, err = OpenStore(dir); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		s.Update(func(d *DB) error { d.Events = append(d.Events, Event{Message: "e"}); return nil })
	}
	s.Update(func(d *DB) error { d.Events = d.Events[1:]; d.AdminHash = "h"; return nil })
	s.Update(func(d *DB) error { d.AdminHash = "non"; return errors.New("annulé") })
	// Écriture refusée par la base : la copie en mémoire ne doit pas prendre d'avance.
	if _, err := s.conn.Exec("CREATE TRIGGER stop BEFORE INSERT ON agents BEGIN SELECT RAISE(ABORT, 'plein'); END"); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(d *DB) error { d.AdminHash = "non"; d.Agents["a"] = &Agent{}; return nil }); err == nil {
		t.Error("erreur d'écriture ignorée")
	}
	if s.View().AdminHash != "h" || s.View().Agents["a"] != nil {
		t.Error("modification non enregistrée mais visible")
	}
	s.Close()
	if s, err = OpenStore(dir); err != nil {
		t.Fatal(err)
	}
	if v := s.View(); v.AdminHash != "h" || len(v.Events) != 2 || v.Events[0].Seq != 2 || v.Agents["a"] != nil {
		t.Errorf("état inattendu : %+v", v)
	}
	if _, err := s.conn.Exec("PRAGMA user_version = 99"); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := OpenStore(dir); err == nil || !strings.Contains(err.Error(), "plus récente") {
		t.Error("base d'une version future acceptée :", err)
	}
}
