package server

import (
	"testing"
	"time"

	"certmanager/internal/pki"
)

func TestTrash(t *testing.T) {
	s, c := newTest(t)
	ca, caKey, err := pki.NewCA("Test")
	if err != nil {
		t.Fatal(err)
	}
	key, _ := pki.NewKey("ecdsa")
	leaf, err := pki.Sign(ca, caKey, key.Public(), []string{"www.exemple.fr"}, 90)
	if err != nil {
		t.Fatal(err)
	}
	kp, _ := pki.KeyPEM(key)
	ok := func(method, path string, in any) map[string]any {
		t.Helper()
		code, out := c.call(method, path, in)
		if code != 200 {
			t.Fatalf("%s %s : %d %v", method, path, code, out)
		}
		return out
	}
	add := func() string {
		t.Helper()
		return ok("POST", "/api/certs/import", map[string]any{"name": "Site", "pem": pki.CertPEM(leaf), "key": kp})["id"].(string)
	}
	trash := func() []any { t.Helper(); return ok("GET", "/api/state", nil)["trash"].([]any) }

	// Un certificat encore déployé ne part pas à la corbeille.
	id := add()
	s.store.Update(func(d *DB) error { d.Deployments["d"] = &Deployment{ID: "d", CertID: id}; return nil })
	if code, _ := c.call("DELETE", "/api/certs/"+id, nil); code != 400 || len(trash()) != 0 {
		t.Fatal("un certificat déployé a été supprimé")
	}
	ok("DELETE", "/api/deployments/d", nil)

	s.store.Update(func(d *DB) error {
		x := d.Certificates[id]
		x.Failures, x.NextTry, x.AlertedDays = 3, time.Now().Add(time.Hour), 30
		return nil
	})
	ok("DELETE", "/api/certs/"+id, nil)
	if l := trash(); len(l) != 1 || l[0].(map[string]any)["name"] != "Site" || l[0].(map[string]any)["notAfter"] == nil {
		t.Fatalf("corbeille : %v", l)
	}
	if s.store.View().Certificates[id] != nil {
		t.Fatal("le certificat supprimé est encore actif")
	}

	// La corbeille survit à un redémarrage, clé privée comprise.
	dir := s.cfg.DataDir
	s.Close()
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s.store = st

	// Le nom a été repris : le certificat revient sous un autre.
	second := add()
	if out := ok("POST", "/api/trash/"+id+"/restore", nil); out["name"] != "Site (2)" || out["renamed"] != true {
		t.Fatalf("restauration : %v", out)
	}
	x := st.View().Certificates[id]
	if x == nil || x.Failures != 0 || !x.NextTry.IsZero() || x.AlertedDays != 0 || len(trash()) != 0 {
		t.Fatalf("certificat mal restauré : %+v", x)
	}
	if got, err := st.Unseal(x.Current().KeyEnc, "key:"+x.Current().ID); err != nil || got != kp {
		t.Fatal("clé privée perdue", err)
	}
	if code, _ := c.call("POST", "/api/trash/"+id+"/restore", nil); code != 404 {
		t.Fatal("restauré deux fois")
	}

	// Suppression définitive, puis corbeille vidée.
	ok("DELETE", "/api/certs/"+id, nil)
	ok("DELETE", "/api/trash/"+id, nil)
	ok("DELETE", "/api/certs/"+second, nil)
	if len(trash()) != 1 {
		t.Fatal("un seul certificat attendu dans la corbeille")
	}
	ok("DELETE", "/api/trash", nil)
	if len(trash()) != 0 || len(st.View().Certificates) != 0 {
		t.Fatal("la corbeille n'est pas vide")
	}

	c.cookie = nil
	if code, _ := c.call("DELETE", "/api/trash", nil); code != 401 {
		t.Fatal("corbeille ouverte sans connexion")
	}
}
