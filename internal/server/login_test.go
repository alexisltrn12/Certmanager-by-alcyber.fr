package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// firstPW lit le mot de passe de départ tiré au hasard, écrit dans le dossier de données.
func firstPW(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, initialPwFile))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func TestFirstLogin(t *testing.T) {
	cfg := &Config{Listen: ":8443", Hostnames: []string{"certs.exemple.fr"}, DataDir: t.TempDir()}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	start := firstPW(t, cfg.DataDir)
	c, other := &testClient{t: t, h: s.routes()}, &testClient{t: t, h: s.routes()}
	for _, x := range []*testClient{c, other} {
		if code, out := x.call("POST", "/api/login", map[string]any{"login": "Admin", "password": start}); code != 200 {
			t.Fatal(out)
		}
	}
	if _, out := c.call("GET", "/api/state", nil); out["mustChange"] != true || out["chooseCa"] != true || len(out) != 2 {
		t.Errorf("état donné avant le changement de mot de passe : %v", out)
	}
	for _, p := range []string{"/api/tokens", "/api/certs/import", "/api/totp/setup", "/api/ldap"} {
		if code, _ := c.call("POST", p, map[string]any{"confirm": start}); code != 403 {
			t.Errorf("%s accessible avec le mot de passe de départ : %d", p, code)
		}
	}
	if code, _ := c.call("POST", "/api/password", map[string]any{"next": "court"}); code != 400 || !s.store.View().MustChange {
		t.Error("mot de passe trop court accepté")
	}
	if code, out := c.call("POST", "/api/password", map[string]any{"next": testPw}); code != 200 {
		t.Fatal(out)
	}
	// Après le mot de passe vient l'activation de la double authentification ; on la considère faite ici.
	s.passEnroll()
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
	}{{"admin", start, 403}, {"root", testPw, 403}, {"admin", testPw, 200}} {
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
	if db := s.store.View(); db.MustChange || checkPassword(db.AdminHash, start) {
		t.Error("reset-password remet le mot de passe de départ")
	}
	if _, err := os.Stat(filepath.Join(cfg.DataDir, initialPwFile)); err != nil {
		t.Error(err)
	}
}
