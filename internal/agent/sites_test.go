//go:build linux

package agent

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

// Un arrêt brutal au milieu d'un changement : ce que l'agent a écrit est annulé, ce que quelqu'un d'autre a écrit est gardé.
func TestJournal(t *testing.T) {
	dir := t.TempDir()
	c := &Config{dir: dir}
	conf, crt, mine := filepath.Join(dir, "site.conf"), filepath.Join(dir, "a.crt"), filepath.Join(dir, "b.conf")
	os.WriteFile(conf, []byte("ancien"), 0o640)
	os.WriteFile(mine, []byte("ancien"), 0o644)
	var undo []saved
	for _, p := range []string{crt, conf, mine} {
		s, err := snapshot(p)
		if err != nil {
			t.Fatal(err)
		}
		undo = append(undo, s)
	}
	if err := c.writeJournal("inconnu", &siteChange{}, undo, [][]byte{[]byte("cert"), []byte("nouveau"), []byte("nouveau")}); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(c.journalPath()); st.Mode().Perm() != 0o600 {
		t.Errorf("journal lisible par d'autres : %v", st.Mode())
	}
	os.WriteFile(crt, []byte("cert"), 0o644)
	os.WriteFile(conf, []byte("nouveau"), 0o640)
	os.WriteFile(mine, []byte("écrit à la main"), 0o644)
	c.recoverSite(context.Background()) // le service « inconnu » n'est pas rechargé
	if exists(crt) || exists(c.journalPath()) {
		t.Error("nouveau certificat ou journal encore là")
	}
	if b, _ := os.ReadFile(conf); string(b) != "ancien" {
		t.Errorf("configuration : %s", b)
	}
	if st, _ := os.Stat(conf); st.Mode().Perm() != 0o640 {
		t.Errorf("droits : %v", st.Mode())
	}
	if b, _ := os.ReadFile(mine); string(b) != "écrit à la main" {
		t.Error("modification de quelqu'un d'autre écrasée")
	}
}

func TestFreeFiles(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.fr.key"), nil, 0o600)
	for name, want := range map[string]string{"a.fr": "a.fr-2", "*.a.fr": "wildcard.a.fr", "../../x": "x", "é": "site"} {
		if got, ok := freeFiles(dir, name); !ok || got != filepath.Join(dir, want) {
			t.Errorf("%s : %s", name, got)
		}
	}
}

func TestDiff(t *testing.T) {
	f := &confFile{real: "/x", data: []byte("a\n  b /old;\nc")}
	d := diff(f, bytes.Replace(f.data, []byte("/old"), []byte("/new"), 1))
	if len(d) != 1 || d[0].Line != 2 || d[0].Before != "b /old;" || d[0].After != "b /new;" {
		t.Errorf("%+v", d)
	}
}

// Le bouton « Remettre comme avant » dépend de ce contrôle : il manque un seul fichier et le retour est impossible.
func TestOldPair(t *testing.T) {
	b, _ := bundle(t)
	files := map[string]string{"old_cert": b.LeafPEM, "old_key": b.KeyPEM, "old_chain": b.LeafPEM}
	for _, missing := range []string{"", "old_cert", "old_key", "old_chain"} {
		dir, p := t.TempDir(), map[string]string{}
		for k, data := range files {
			if p[k] = filepath.Join(dir, k); k != missing {
				os.WriteFile(p[k], []byte(data), 0o600)
			}
		}
		if _, err := oldPair(p); (err != nil) != (missing != "") {
			t.Errorf("sans %q : %v", missing, err)
		}
	}
}
