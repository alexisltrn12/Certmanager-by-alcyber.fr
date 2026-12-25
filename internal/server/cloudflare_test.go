package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

// Renommer une source ne doit perdre ni son jeton, ni son compte Let's Encrypt, ni ses certificats.
func TestRenameSource(t *testing.T) {
	s, c := newTest(t)
	cf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"success":true,"result":[{"id":"1","name":"exemple.net"},{"id":"2","name":"exemple.fr"}]}`)
	}))
	defer cf.Close()
	defer func(u string) { cloudflareAPI = u }(cloudflareAPI)
	cloudflareAPI = cf.URL

	const token = "jeton-de-test-assez-long"
	for _, name := range []string{"A", "B"} {
		if code, out := c.call("POST", "/api/cloudflare", map[string]any{"name": name, "email": "a@exemple.fr", "token": token}); code != 200 {
			t.Fatal(out)
		}
	}
	s.store.Update(func(d *DB) error {
		d.ACMEKeys["A"], d.ACMEKeys["C"] = s.store.Seal("compte de A", "acme:A"), "reste d'une source supprimée"
		d.Certificates["1"] = &Certificate{ID: "1", Name: "un", Source: "issuer", Issuer: "A"}
		d.Certificates["2"] = &Certificate{ID: "2", Name: "deux", Source: "issuer", Issuer: "B"}
		d.Trash["3"] = &Trashed{Cert: &Certificate{ID: "3", Name: "trois", Source: "issuer", Issuer: "A"}}
		return nil
	})
	rename := func(from, to string) int {
		code, _ := c.call("POST", "/api/cloudflare/rename", map[string]any{"name": from, "newName": to})
		return code
	}
	s.inflight.Store("1", true)
	if rename("A", "C") == 200 || s.issuer("A") == nil || s.store.View().Certificates["1"].Issuer != "A" {
		t.Fatal("renommée pendant une demande")
	}
	s.inflight.Delete("1")
	for _, bad := range [][2]string{{"A", "B"}, {"A", " "}, {"absente", "C"}} {
		if rename(bad[0], bad[1]) == 200 {
			t.Fatal("accepté :", bad)
		}
	}
	if code := rename("A", " C "); code != 200 {
		t.Fatal(code)
	}

	db := s.store.View()
	if db.Certificates["1"].Issuer != "C" || db.Certificates["2"].Issuer != "B" || db.Trash["3"].Cert.Issuer != "C" {
		t.Error("un certificat n'a pas la bonne source")
	}
	if p, err := s.store.Unseal(db.ACMEKeys["C"], "acme:C"); err != nil || p != "compte de A" || db.ACMEKeys["A"] != "" {
		t.Error("compte Let's Encrypt perdu", err)
	}
	is, _ := s.issuer("C").(*acmeIssuer)
	if s.issuer("A") != nil || is == nil || is.dns.(cloudflareDNS).token != token || is.cfg.Name != "C" {
		t.Error("source non remplacée en mémoire")
	}
	for _, m := range db.Issuers { // comme au prochain démarrage
		if _, err := s.buildManaged(m); err != nil {
			t.Error(m.Name, err)
		}
	}
}

// Une source créée avant la 1.28 n'a pas de domaines enregistrés : ils sont relevés au démarrage.
func TestRefreshZones(t *testing.T) {
	s, c := newTest(t)
	ok := true
	cf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !ok {
			w.WriteHeader(500)
			return
		}
		io.WriteString(w, `{"success":true,"result":[{"id":"1","name":"exemple.net"},{"id":"2","name":"exemple.fr"}]}`)
	}))
	defer cf.Close()
	defer func(u string) { cloudflareAPI = u }(cloudflareAPI)
	cloudflareAPI = cf.URL
	s.store.Update(func(d *DB) error {
		d.Issuers = []ManagedIssuer{{Name: "A", TokenEnc: s.store.Seal("jeton", "cloudflare:A")}}
		return nil
	})
	for range 2 {
		s.refreshZones(context.Background())
		if got := s.store.View().Issuers[0].Zones; !slices.Equal(got, []string{"exemple.fr", "exemple.net"}) {
			t.Fatal(got)
		}
		ok = false // une coupure n'efface rien
	}
	_, out := c.call("GET", "/api/state", nil)
	if z, _ := out["issuers"].([]any)[0].(map[string]any)["zones"].([]any); len(z) != 2 {
		t.Error(out["issuers"])
	}
}
