package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"certmanager/internal/proto"
)

func TestUpdateCheck(t *testing.T) {
	now := time.Now()
	release := func(tag string, age time.Duration, assets string) string {
		return fmt.Sprintf(`{"tag_name":%q,"published_at":%q,"assets":%s}`, tag, now.Add(-age).UTC().Format(time.RFC3339), assets)
	}
	body, code := "", 200
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(code)
		w.Write([]byte(body))
	}))
	defer ts.Close()

	for _, x := range []struct{ name, body, want string }{
		{"plus récente", release("v99.0.0", time.Hour, `[{}]`), "99.0.0"},
		{"la même", release("v"+proto.AgentVersion, time.Hour, `[{}]`), ""},
		{"plus ancienne", release("v1.0.0", time.Hour, `[{}]`), ""},
		{"programmes absents", release("v99.0.0", time.Hour, `[]`), ""},
		{"tout juste publiée", release("v99.0.0", time.Minute, `[{}]`), ""},
		{"numéro illisible", release("v99.0.0/../../x", time.Hour, `[{}]`), ""},
		{"réponse vide", `{}`, ""},
	} {
		u := newUpdateCheck()
		u.url, body = ts.URL, x.body
		if err := u.check(context.Background(), now); err != nil {
			t.Error(x.name, err)
		}
		v := u.view(now)
		if v.Version != x.want || v.Failed {
			t.Errorf("%s : %+v", x.name, v)
		}
		if x.want != "" && v.URL != releasesURL+"/tag/v"+x.want {
			t.Error(v.URL)
		}
	}

	// Sans Internet dès le départ : signalé tout de suite.
	u := newUpdateCheck()
	u.url = "http://127.0.0.1:1"
	if u.view(now).Failed {
		t.Error("aucun essai n'a encore eu lieu")
	}
	if u.check(context.Background(), now) == nil || !u.view(now).Failed {
		t.Error("panne non signalée")
	}

	// Une panne après une réponse : silencieuse un jour, et la version déjà vue reste affichée.
	u.url, body = ts.URL, release("v99.0.0", time.Hour, `[{}]`)
	if err := u.check(context.Background(), now); err != nil {
		t.Fatal(err)
	}
	code = 403
	if u.check(context.Background(), now.Add(time.Hour)) == nil {
		t.Error("erreur attendue")
	}
	if v := u.view(now.Add(time.Hour)); v.Failed || v.Version != "99.0.0" {
		t.Errorf("%+v", v)
	}
	if v := u.view(now.Add(25 * time.Hour)); !v.Failed || v.Version != "99.0.0" {
		t.Errorf("%+v", v)
	}
}

func TestUpdateCheckOff(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.json")
	load := func(json, env string) *Config {
		t.Helper()
		t.Setenv("CERTMANAGER_CHECK_UPDATES", env)
		os.WriteFile(path, []byte(json), 0o600)
		c, err := LoadConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	for _, x := range []struct {
		json, env string
		want      bool
	}{
		{`{"hostnames":["a"]}`, "", true},
		{`{"hostnames":["a"],"check_updates":false}`, "", false},
		{`{"hostnames":["a"]}`, "false", false},
		{`{"hostnames":["a"],"check_updates":false}`, "true", true},
	} {
		if got := load(x.json, x.env).CheckUpdates; got != x.want {
			t.Errorf("%s, %q : %v", x.json, x.env, got)
		}
	}
	t.Setenv("CERTMANAGER_CHECK_UPDATES", "peut-être")
	if _, err := LoadConfig(path); err == nil {
		t.Error("valeur illisible acceptée")
	}

	s, c := newTest(t)
	if _, m := c.call("GET", "/api/state", nil); m["update"] != nil {
		t.Error("vérification désactivée : rien à afficher")
	}
	s.cfg.CheckUpdates = true
	if _, m := c.call("GET", "/api/state", nil); m["update"] == nil {
		t.Error("état de la vérification absent")
	}
}
