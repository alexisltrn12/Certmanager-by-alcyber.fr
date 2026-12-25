package server

import "testing"

// Le logo de Let's Encrypt ne va qu'aux sources qui l'utilisent vraiment.
func TestLetsEncryptSources(t *testing.T) {
	s, c := newTest(t)
	s.cfg.Issuers = []IssuerConfig{
		{Name: "réel", Type: "acme", Directory: letsEncrypt},
		{Name: "essai", Type: "acme", Directory: letsEncryptStaging},
		{Name: "autre", Type: "acme", Directory: "https://acme.zerossl.com/v2/DV90"},
		{Name: "imitation", Type: "acme", Directory: "https://acme-v02.api.letsencrypt.org.exemple.fr/directory"},
		{Name: "interne", Type: "local_ca"},
	}
	s.store.Update(func(d *DB) error { d.Issuers = []ManagedIssuer{{Name: "cloudflare"}}; return nil })
	want := map[string]bool{"réel": true, "essai": true, "autre": false, "imitation": false, "interne": false, "cloudflare": true}
	code, out := c.call("GET", "/api/state", nil)
	list, _ := out["issuers"].([]any)
	if code != 200 || len(list) != len(want) {
		t.Fatal(code, out["issuers"])
	}
	for _, x := range list {
		i := x.(map[string]any)
		if i["letsEncrypt"] != want[i["name"].(string)] {
			t.Errorf("%v : %v", i["name"], i["letsEncrypt"])
		}
	}
}
