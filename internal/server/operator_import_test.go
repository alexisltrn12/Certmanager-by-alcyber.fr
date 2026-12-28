package server

import (
	"crypto"
	"crypto/x509"
	"testing"

	"certmanager/internal/pki"
)

func TestOperatorImport(t *testing.T) {
	s, c := newTest(t)
	ca, caKey, _ := pki.NewCA("Interne")
	other, otherKey, _ := pki.NewCA("Interne") // même nom, autre clé
	id := ""
	send := func(ca *x509.Certificate, k crypto.Signer) int {
		key, _ := pki.NewKey("ecdsa")
		leaf, err := pki.Sign(ca, k, key.Public(), []string{"www.exemple.fr"}, 90)
		if err != nil {
			t.Fatal(err)
		}
		kp, _ := pki.KeyPEM(key)
		code, out := c.call("POST", "/api/certs/import", map[string]any{"certId": id, "pem": pki.CertPEM(leaf, ca), "key": kp})
		if x, ok := out["id"].(string); ok {
			id = x
		}
		return code
	}
	if code := send(ca, caKey); code != 200 || id == "" {
		t.Fatal(code)
	}
	as(s, "id", "alice", roleOperator)
	if code := send(ca, caKey); code != 200 {
		t.Error("même autorité refusée", code)
	}
	if code := send(other, otherKey); code != 403 {
		t.Error("autre autorité acceptée", code)
	}
	s.store.Update(func(d *DB) error { d.Web = &WebSettings{Name: "www.exemple.fr", CertID: id, Port: 443}; return nil })
	if code := send(ca, caKey); code != 403 {
		t.Error("certificat de l'interface remplacé", code)
	}
	s.store.Update(func(d *DB) error { d.Web = nil; d.Certificates[id].Source = "issuer"; return nil })
	if code := send(ca, caKey); code != 403 {
		t.Error("certificat d'une source remplacé", code)
	}
	as(s, "", "", roleAdmin)
	if code := send(other, otherKey); code != 200 {
		t.Error("refusé à un administrateur", code)
	}
}

// Une installation jamais ouverte avant la 2.0 ne garde pas son mot de passe connu de tous.
func TestOldStartPassword(t *testing.T) {
	cfg := &Config{Listen: ":8443", Hostnames: []string{"certs.exemple.fr"}, DataDir: t.TempDir()}
	for i, must := range []bool{true, false} { // false : choisi par l'administrateur, donc gardé
		s, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		s.store.Update(func(d *DB) error { d.AdminHash, d.MustChange = hashPassword(oldStartPw), must; return nil })
		s.Close()
		if s, err = New(cfg); err != nil {
			t.Fatal(err)
		}
		db := s.store.View()
		if checkPassword(db.AdminHash, oldStartPw) == must || db.MustChange != must {
			t.Error(i, "mot de passe de départ")
		}
		if must && !checkPassword(db.AdminHash, firstPW(t, cfg.DataDir)) {
			t.Error("le fichier ne donne pas le nouveau mot de passe")
		}
		s.Close()
	}
}
