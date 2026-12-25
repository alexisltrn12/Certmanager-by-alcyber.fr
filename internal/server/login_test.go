package server

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFirstLogin(t *testing.T) {
	cfg := &Config{Listen: ":8443", Hostnames: []string{"certs.exemple.fr"}, DataDir: t.TempDir()}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c, other := &testClient{t: t, h: s.routes()}, &testClient{t: t, h: s.routes()}
	for _, x := range []*testClient{c, other} {
		if code, out := x.call("POST", "/api/login", map[string]any{"login": "Admin", "password": startPw}); code != 200 {
			t.Fatal(out)
		}
	}
	if _, out := c.call("GET", "/api/state", nil); out["mustChange"] != true || out["chooseCa"] != true || len(out) != 2 {
		t.Errorf("état donné avant le changement de mot de passe : %v", out)
	}
	for _, p := range []string{"/api/tokens", "/api/certs/import", "/api/totp/setup", "/api/ldap"} {
		if code, _ := c.call("POST", p, map[string]any{"confirm": startPw}); code != 403 {
			t.Errorf("%s accessible avec le mot de passe de départ : %d", p, code)
		}
	}
	if code, _ := c.call("POST", "/api/password", map[string]any{"next": startPw}); code != 400 || !s.store.View().MustChange {
		t.Error("mot de passe de départ gardé")
	}
	if code, out := c.call("POST", "/api/password", map[string]any{"next": testPw}); code != 200 {
		t.Fatal(out)
	}
	if code, out := c.call("GET", "/api/state", nil); code != 200 || out["agentFiles"] == nil {
		t.Error("accès refusé après le changement")
	}
	if code, _ := other.call("POST", "/api/password", map[string]any{"next": "un autre mot de passe"}); code != 401 {
		t.Error("l'autre session peut encore choisir le mot de passe", code)
	}
	if code, _ := c.call("POST", "/api/password", map[string]any{"next": "un autre mot de passe"}); code != 403 {
		t.Error("mot de passe actuel non demandé après la première connexion", code)
	}
	for _, x := range []struct {
		login, pw string
		code      int
	}{{"admin", startPw, 403}, {"root", testPw, 403}, {"admin", testPw, 200}} {
		if code, out := other.call("POST", "/api/login", map[string]any{"login": x.login, "password": x.pw}); code != x.code {
			t.Errorf("%s : %d %v", x.login, code, out)
		}
	}
	s.Close()

	// Un serveur déjà en service garde son mot de passe au redémarrage et ne revient jamais à celui de départ.
	if s, err = New(cfg); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if db := s.store.View(); db.MustChange || !checkPassword(db.AdminHash, testPw) {
		t.Error("mot de passe perdu au redémarrage")
	}
	if err := s.ResetPassword(); err != nil {
		t.Fatal(err)
	}
	if db := s.store.View(); db.MustChange || checkPassword(db.AdminHash, startPw) {
		t.Error("reset-password remet le mot de passe de départ")
	}
	if _, err := os.Stat(filepath.Join(cfg.DataDir, initialPwFile)); err != nil {
		t.Error(err)
	}
}
