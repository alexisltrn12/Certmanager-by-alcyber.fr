package server

import (
	"bytes"
	"net/http/httptest"
	"testing"
	"time"
)

// auto refait ce que la page demande toute seule, sans que personne s'en serve.
func (c *testClient) auto(method, path string) int {
	r := httptest.NewRequest(method, path, bytes.NewReader(nil))
	r.Header.Set("X-Certmanager", "1")
	r.Header.Set(autoHeader, "1")
	r.AddCookie(c.cookie)
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, r)
	return w.Code
}

// quiet recule la dernière activité et la fin de toutes les sessions.
func quiet(s *Server, d time.Duration) {
	s.auth.mu.Lock()
	defer s.auth.mu.Unlock()
	for k, x := range s.auth.sessions {
		x.seen, x.exp = x.seen.Add(-d), x.exp.Add(-d)
		s.auth.sessions[k] = x
	}
}

func TestIdle(t *testing.T) {
	s, c := newTest(t)
	login := func() {
		t.Helper()
		if code, out := c.call("POST", "/api/login", map[string]any{"password": testPw}); code != 200 {
			t.Fatal(out)
		}
		s.passEnroll()
	}
	// L'actualisation automatique de la page ne prolonge rien.
	quiet(s, 20*time.Minute)
	if code := c.auto("GET", "/api/state"); code != 200 {
		t.Fatal(code)
	}
	quiet(s, 11*time.Minute)
	if code := c.auto("GET", "/api/state"); code != 401 {
		t.Error("session encore ouverte", code)
	}
	if code, _ := c.call("GET", "/api/state", nil); code != 401 {
		t.Error("une session fermée ne doit pas revenir", code)
	}

	// Une personne présente reste connectée, mais pas au-delà de 8 heures.
	login()
	for i := range 17 {
		quiet(s, 29*time.Minute)
		want := 200
		if i == 16 {
			want = 401
		}
		if code, _ := c.call("POST", "/api/activity", nil); code != want {
			t.Fatalf("passage %d : %d", i, code)
		}
	}

	// Le réglage vaut aussitôt pour les sessions ouvertes.
	login()
	for _, n := range []int{-1, 4, 481} {
		if code, _ := c.call("POST", "/api/idle", map[string]any{"minutes": n}); code != 400 {
			t.Errorf("%d minutes acceptées", n)
		}
	}
	if code, _ := c.call("POST", "/api/idle", map[string]any{"minutes": 0}); code != 200 {
		t.Fatal(code)
	}
	quiet(s, 7*time.Hour)
	if code := c.auto("GET", "/api/state"); code != 200 {
		t.Error("déconnecté malgré le réglage", code)
	}
	if code, _ := c.call("POST", "/api/idle", map[string]any{"minutes": 5}); code != 200 {
		t.Fatal(code)
	}
	quiet(s, 6*time.Minute)
	if code := c.auto("POST", "/api/activity"); code != 401 {
		t.Error("nouvelle durée ignorée", code)
	}
}
