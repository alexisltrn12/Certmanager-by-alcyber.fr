package server

import (
	"context"
	"crypto"
	"crypto/x509"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"certmanager/internal/pki"

	"golang.org/x/crypto/acme"
)

// fakeAuthority délivre comme l'autorité interne, et note ce qu'on lui demande d'annuler.
type fakeAuthority struct {
	Issuer
	reasons []acme.CRLReasonCode
	serials []*big.Int
	badKeys int
	refuse  *big.Int
}

func (f *fakeAuthority) Revoke(_ context.Context, leaf *x509.Certificate, key crypto.Signer, reason acme.CRLReasonCode) error {
	if f.refuse != nil && leaf.SerialNumber.Cmp(f.refuse) == 0 {
		return errAuthority
	}
	if !samePublic(leaf, key) {
		f.badKeys++
	}
	f.reasons, f.serials = append(f.reasons, reason), append(f.serials, leaf.SerialNumber)
	return nil
}

func TestRevoke(t *testing.T) {
	s, c := newTest(t)
	dir := t.TempDir()
	ca, err := s.newLocalCA(IssuerConfig{Name: "acme", Days: 90, CACert: filepath.Join(dir, "ca.crt"), CAKey: filepath.Join(dir, "ca.key")})
	if err != nil {
		t.Fatal(err)
	}
	auth := &fakeAuthority{Issuer: ca}
	s.setIssuer("acme", auth)
	code, out := c.call("POST", "/api/certs/issue", map[string]any{"name": "Site", "domains": []string{"www.exemple.fr"}, "issuer": "acme", "keyType": "ecdsa"})
	if code != 200 {
		t.Fatal(out)
	}
	id := out["id"].(string)
	s.wg.Wait()
	get := func() *Certificate { return s.store.View().Certificates[id] }
	revoke := func(reason string, replace bool, pw string) (int, string) {
		t.Helper()
		code, out := c.call("POST", "/api/certs/"+id+"/revoke", map[string]any{"reason": reason, "replace": replace, "confirm": pw})
		s.wg.Wait()
		msg, _ := out["error"].(string)
		return code, msg
	}
	if cv(t, c, id)["canRevoke"] != true {
		t.Fatal("révocation non proposée")
	}
	if code, msg := revoke("stolen", true, "faux"); code == 200 || !strings.Contains(msg, "mot de passe") {
		t.Error(code, msg)
	}
	if code, _ := revoke("autre", true, testPw); code != 400 {
		t.Error("raison inconnue acceptée")
	}
	if len(auth.serials) != 0 {
		t.Fatal("révoqué malgré un refus")
	}

	// Clé volée : toutes les versions encore valables sont annulées, puis une nouvelle clé est demandée.
	s.startIssue(id)
	s.wg.Wait()
	old := get().Current().ID
	if code, msg := revoke("stolen", true, testPw); code != 200 {
		t.Fatal(msg)
	}
	x := get()
	if len(auth.serials) != 2 || auth.reasons[0] != acme.CRLReasonKeyCompromise || auth.badKeys != 0 {
		t.Errorf("%+v", auth)
	}
	if v := x.Current(); v.ID == old || v.revoked() || !x.AutoRenew || len(x.Versions) != 3 {
		t.Errorf("remplaçant absent : %+v", x)
	}
	for _, v := range x.Versions[:2] {
		if !v.revoked() {
			t.Error("ancienne version encore valable")
		}
	}

	// Refus de l'autorité : rien n'est marqué comme révoqué.
	list, _ := x509Of(x.Current())
	auth.refuse = list.SerialNumber
	if code, msg := revoke("replaced", false, testPw); code == 200 || !strings.Contains(msg, errAuthority.Error()) || get().Current().revoked() || !get().AutoRenew {
		t.Error(code, msg)
	}
	auth.refuse = nil

	// Plus utile : pas de remplaçant, même au passage suivant du planificateur, et plus d'installation.
	if code, msg := revoke("unused", false, testPw); code != 200 {
		t.Fatal(msg)
	}
	s.tick(time.Now())
	s.wg.Wait()
	if x := get(); !x.Current().revoked() || x.AutoRenew || len(x.Versions) != 3 {
		t.Errorf("renouvelé sans demande : %+v", x)
	}
	if cv(t, c, id)["current"].(map[string]any)["revoked"] != true {
		t.Error("état non affiché")
	}
	if code, msg := revoke("unused", false, testPw); code == 200 || !strings.Contains(msg, "aucune version") {
		t.Error(code, msg)
	}
	s.store.Update(func(d *DB) error { d.Agents["n"] = &Agent{ID: "n", Name: "web", OS: "linux"}; return nil })
	if code, out := c.call("POST", "/api/deployments", map[string]any{"certId": id, "agentId": "n", "kind": "nginx",
		"params": map[string]string{"cert_path": "/etc/nginx/ssl/a.crt", "key_path": "/etc/nginx/ssl/a.key"}}); code != 400 || !strings.Contains(out["error"].(string), "révoqué") {
		t.Error("certificat révoqué installé :", code, out)
	}

	// Avec un remplaçant demandé mais en échec, le planificateur réessaie.
	s.store.Update(func(d *DB) error { d.Certificates[id].AutoRenew = true; return nil })
	s.tick(time.Now())
	s.wg.Wait()
	if get().Current().revoked() {
		t.Error("remplaçant non demandé")
	}

	addTestCert(t, c, "importe.exemple.fr")
	for _, x := range s.store.View().Certificates {
		if x.Source != "issuer" {
			if code, _ := c.call("POST", "/api/certs/"+x.ID+"/revoke", map[string]any{"reason": "unused", "confirm": testPw}); code != 400 {
				t.Error("certificat importé révoqué")
			}
		}
	}
}

func x509Of(v *Version) (*x509.Certificate, error) {
	list, err := pki.ParseCerts([]byte(v.LeafPEM))
	if err != nil {
		return nil, err
	}
	return list[0], nil
}
