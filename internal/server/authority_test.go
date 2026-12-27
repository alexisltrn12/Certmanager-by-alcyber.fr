package server

import (
	"context"
	"crypto/x509"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"certmanager/internal/pki"
)

func newAuthority(t *testing.T, c *testClient, name string, domains ...string) {
	t.Helper()
	if code, out := c.call("POST", "/api/sources/authority", map[string]any{"name": name, "domains": domains, "years": 20, "days": 90}); code != 200 {
		t.Fatal(code, out)
	}
}

// De la création au renouvellement : un poste qui connaît l'autorité accepte ses certificats, et seulement pour ses domaines.
func TestAuthority(t *testing.T) {
	s, c := newTest(t)
	newAuthority(t, c, "Interne", "alcyber.net", "*.local")

	_, out := c.call("GET", "/api/state", nil)
	i := out["issuers"].([]any)[0].(map[string]any)
	view, _ := i["ca"].(map[string]any)
	if i["type"] != "local_ca" || i["editable"] != true || view == nil || strings.Contains(view["pem"].(string), "PRIVATE") {
		t.Fatal(i)
	}
	root := onePEM(view["pem"].(string))
	if !root.IsCA || !root.MaxPathLenZero || !root.PermittedDNSDomainsCritical || !slices.Equal(root.PermittedDNSDomains, []string{"alcyber.net", "local"}) || caYears(root) != 20 {
		t.Error("autorité mal faite")
	}

	names := []string{"srv-dc1.alcyber.net", "*.local", "192.168.1.10"}
	code, out := c.call("POST", "/api/certs/issue", map[string]any{"name": "dc", "domains": names, "issuer": "Interne", "force": true})
	if s.wg.Wait(); code != 200 {
		t.Fatal(out)
	}
	id := out["id"].(string)
	trust := x509.NewCertPool()
	trust.AddCert(root)
	leaf := func() *x509.Certificate {
		v := s.store.View().Certificates[id].Current()
		if v == nil {
			t.Fatal(s.store.View().Certificates[id].LastError)
		}
		return onePEM(v.LeafPEM)
	}
	for _, n := range []string{"srv-dc1.alcyber.net", "imprimante.local", "192.168.1.10"} {
		if _, err := leaf().Verify(x509.VerifyOptions{Roots: trust, DNSName: n}); err != nil {
			t.Error(n, err)
		}
	}

	// OpenSSL lirait une adresse seule comme un domaine interdit.
	key, _ := pki.NewKey("ecdsa")
	ip, err := s.issuer("Interne").Issue(context.Background(), key, nil, []string{"192.168.1.10"})
	if err != nil || ip[0].Subject.CommonName != "IP 192.168.1.10" {
		t.Error("nom commun d'une adresse IP", err)
	}

	// Même avec la clé volée, rien d'autre n'est accepté.
	ca := s.issuer("Interne").(*localCA)
	for _, n := range []string{"www.banque.fr", "faux-alcyber.net", "8.8.8.8"} {
		x, err := pki.Sign(ca.cert, ca.key, key.Public(), []string{n}, 90)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := x.Verify(x509.VerifyOptions{Roots: trust, DNSName: n}); err == nil {
			t.Error("accepté par un poste :", n)
		}
		if code, _ := c.call("POST", "/api/certs/issue", map[string]any{"domains": []string{n}, "issuer": "Interne", "force": true}); code == 200 {
			t.Error("demande acceptée :", n)
		}
	}
	if code, _ := c.call("POST", "/api/web", map[string]any{"name": "certs.exemple.fr", "issuer": "Interne", "port": 443, "force": true}); code == 200 {
		t.Error("adresse de l'interface acceptée hors des domaines")
	}

	// Renommée puis redémarrée, elle renouvelle avec la même clé et le même certificat.
	if code, out := c.call("POST", "/api/sources/rename", map[string]any{"name": "Interne", "newName": "Maison"}); code != 200 {
		t.Fatal(out)
	}
	if b := s.store.View().badKeys(s.store); len(b) > 0 {
		t.Error("la sauvegarde signalerait :", b)
	}
	s.Close()
	s, err = New(s.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c.h = s.routes()
	c.call("POST", "/api/login", map[string]any{"password": testPw})
	s.passEnroll()
	old := leaf()
	if err := s.issue(context.Background(), s.store.View().Certificates[id]); err != nil {
		t.Fatal(err)
	}
	if _, err := leaf().Verify(x509.VerifyOptions{Roots: trust, DNSName: names[0]}); err != nil || leaf().Equal(old) {
		t.Error("non renouvelé", err)
	}

	// Une autorité encore utilisée ne se supprime pas.
	del := func() int {
		code, _ := c.call("POST", "/api/sources/delete", map[string]any{"name": "Maison"})
		return code
	}
	if del() == 200 {
		t.Error("supprimée alors qu'un certificat l'utilise")
	}
	s.store.Update(func(d *DB) error { delete(d.Certificates, id); return nil })
	if code := del(); code != 200 || s.issuer("Maison") != nil || len(s.store.View().Authorities) != 0 {
		t.Error("non supprimée", code)
	}
}

func TestAuthorityRefused(t *testing.T) {
	s, c := newTest(t)
	newAuthority(t, c, "Interne", "exemple.lan")
	ok := func() map[string]any {
		return map[string]any{"name": "Autre", "domains": []string{"exemple.lan"}, "years": 10, "days": 365}
	}
	for name, change := range map[string]func(map[string]any){
		"nom pris":        func(m map[string]any) { m["name"] = "Interne" },
		"nom vide":        func(m map[string]any) { m["name"] = " " },
		"nom trop long":   func(m map[string]any) { m["name"] = strings.Repeat("é", 51) },
		"sans domaine":    func(m map[string]any) { m["domains"] = []string{} },
		"tout Internet":   func(m map[string]any) { m["domains"] = []string{"*"} },
		"un pays":         func(m map[string]any) { m["domains"] = []string{"exemple.lan", "fr"} },
		".com":            func(m map[string]any) { m["domains"] = []string{"*.com"} },
		"une adresse":     func(m map[string]any) { m["domains"] = []string{"10.0.0.1"} },
		"trop d'années":   func(m map[string]any) { m["years"] = 101 },
		"aucune année":    func(m map[string]any) { m["years"] = 0 },
		"certificat long": func(m map[string]any) { m["days"] = 36501 },
		"aucun jour":      func(m map[string]any) { m["days"] = 0 },
	} {
		in := ok()
		change(in)
		if code, _ := c.call("POST", "/api/sources/authority", in); code == 200 || code >= 500 {
			t.Error(name, code)
		}
	}
	if n := len(s.store.View().Authorities); n != 1 {
		t.Error(n)
	}
	in := ok()
	in["name"] = strings.Repeat("é", 50)
	if code, out := c.call("POST", "/api/sources/authority", in); code != 200 {
		t.Error(out)
	}
}

// La fin d'une autorité est annoncée une seule fois, un an avant.
func TestAuthorityEnds(t *testing.T) {
	s, c := newTest(t)
	newAuthority(t, c, "Interne", "exemple.lan")
	count := func() (n int) {
		for _, e := range s.store.View().Events {
			if strings.HasPrefix(e.Message, `L'autorité interne "Interne" expire`) {
				n++
			}
		}
		return
	}
	s.checkAuthorities(s.store.View(), time.Now().AddDate(18, 0, 0))
	if count() != 0 {
		t.Error("trop tôt")
	}
	for range 2 {
		s.checkAuthorities(s.store.View(), time.Now().AddDate(19, 1, 0))
	}
	if count() != 1 {
		t.Error(count())
	}
}

// Une autorité déclarée dans server.json garde ses droits, et son certificat se télécharge aussi.
func TestAuthorityFromFile(t *testing.T) {
	s, _ := newTest(t)
	s.Close()
	s.cfg.Issuers = []IssuerConfig{{Name: "fichier", Type: "local_ca", Days: 90, CACert: s.cfg.DataDir + "/ca-1.crt", CAKey: s.cfg.DataDir + "/ca-1.key"}}
	s, err := New(s.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c := &testClient{t: t, h: http.Handler(s.routes())}
	c.call("POST", "/api/login", map[string]any{"password": testPw})
	s.passEnroll()
	_, out := c.call("GET", "/api/state", nil)
	i := out["issuers"].([]any)[0].(map[string]any)
	if i["editable"] != nil || onePEM(i["ca"].(map[string]any)["pem"].(string)) == nil {
		t.Error(i)
	}
	if err := s.canIssue("fichier", []string{"www.exemple.fr"}); err != nil {
		t.Error(err)
	}
	if code, _ := c.call("POST", "/api/sources/authority", map[string]any{"name": "fichier", "domains": []string{"exemple.lan"}, "years": 10, "days": 90}); code == 200 {
		t.Error("nom déjà pris accepté")
	}
}

// Une autorité de 100 ans reste acceptée, et la durée de ses certificats se change sans la remplacer.
func TestAuthorityDurations(t *testing.T) {
	s, c := newTest(t)
	if code, out := c.call("POST", "/api/sources/authority", map[string]any{"name": "Siècle", "domains": []string{"exemple.lan"}, "years": 100, "days": 36500}); code != 200 {
		t.Fatal(out)
	}
	ca := s.issuer("Siècle").(*localCA).cert
	if y := ca.NotAfter.Year() - time.Now().Year(); y != 100 {
		t.Error(y)
	}
	trust := x509.NewCertPool()
	trust.AddCert(ca)
	sign := func() *x509.Certificate {
		key, _ := pki.NewKey("ecdsa")
		x, err := s.issuer("Siècle").Issue(context.Background(), key, nil, []string{"srv.exemple.lan"})
		if err != nil {
			t.Fatal(err)
		}
		return x[0]
	}
	if _, err := sign().Verify(x509.VerifyOptions{Roots: trust, DNSName: "srv.exemple.lan", CurrentTime: time.Now().AddDate(99, 0, 0)}); err != nil {
		t.Error(err)
	}
	set := func(name string, days int) int {
		code, _ := c.call("POST", "/api/sources/authority/days", map[string]any{"name": name, "days": days})
		return code
	}
	if set("Siècle", 0) == 200 || set("Siècle", 36501) == 200 || set("absente", 30) == 200 || set("Siècle", 30) != 200 {
		t.Error("durée mal contrôlée")
	}
	x := sign()
	if d := x.NotAfter.Sub(time.Now()).Hours() / 24; d < 29 || d > 31 || x.CheckSignatureFrom(ca) != nil || s.store.View().Authorities[0].Days != 30 {
		t.Error(d)
	}
}
