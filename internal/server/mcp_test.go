package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"certmanager/internal/pki"
	"certmanager/internal/proto"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type bearer string

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+string(b))
	r.Host = "certs.exemple.fr" // comme derrière Nginx, sur la même machine
	return http.DefaultTransport.RoundTrip(r)
}

func newKey(t *testing.T, c *testClient, name, role, pw string) string {
	t.Helper()
	code, out := c.call("POST", "/api/keys", map[string]any{"name": name, "role": role, "days": 30, "confirm": pw})
	if code != 200 {
		t.Fatal(code, out)
	}
	return out["key"].(string)
}

// connectAI relie le client officiel du protocole, comme le ferait une IA.
func connectAI(t *testing.T, url, key string) *mcp.ClientSession {
	t.Helper()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(context.Background(),
		&mcp.StreamableClientTransport{Endpoint: url + mcpPath, HTTPClient: &http.Client{Transport: bearer(key)}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}

// ask appelle un outil et renvoie sa réponse en texte.
func ask(t *testing.T, cs *mcp.ClientSession, name string, args any) (string, bool) {
	t.Helper()
	if args == nil {
		args = map[string]any{}
	}
	r, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		return err.Error(), false
	}
	return r.Content[0].(*mcp.TextContent).Text, !r.IsError
}

func toolNames(t *testing.T, cs *mcp.ClientSession) []string {
	t.Helper()
	l, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, x := range l.Tools {
		out = append(out, x.Name)
		if x.Annotations == nil || x.Annotations.ReadOnlyHint != (strings.HasPrefix(x.Name, "list_") || strings.HasPrefix(x.Name, "get_")) {
			t.Errorf("%s : mal annoncé comme lecture ou action", x.Name)
		}
	}
	slices.Sort(out)
	return out
}

func post(t *testing.T, url, key, origin, version, body string) (int, string) {
	t.Helper()
	r, _ := http.NewRequest("POST", url+mcpPath, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	if key != "" {
		r.Header.Set("Authorization", "Bearer "+key)
	}
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	if version != "" {
		r.Header.Set("MCP-Protocol-Version", version)
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

const (
	oldInit = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`
	oldList = `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`
)

func TestMCPAccess(t *testing.T) {
	s, c := newTest(t)
	srv := httptest.NewServer(c.h)
	defer srv.Close()

	if code, _ := post(t, srv.URL, "", "", "", oldInit); code != 401 {
		t.Errorf("sans clé : %d", code)
	}
	for _, in := range []map[string]any{
		{"name": "", "role": "admin", "days": 30, "confirm": testPw},
		{"name": "a", "role": "root", "days": 30, "confirm": testPw},
		{"name": "a", "role": "none", "days": 30, "confirm": testPw},
		{"name": "a", "role": "admin", "days": 0, "confirm": testPw},
		{"name": "a", "role": "admin", "days": 366, "confirm": testPw},
		{"name": "a", "role": "admin", "days": 30, "confirm": "faux"},
	} {
		if code, _ := c.call("POST", "/api/keys", in); code == 200 {
			t.Errorf("clé créée avec %v", in)
		}
	}
	key := newKey(t, c, "IA", "admin", testPw)
	if code, _ := c.call("POST", "/api/keys", map[string]any{"name": "ia", "role": "admin", "days": 30, "confirm": testPw}); code == 200 {
		t.Error("deux clés de même nom")
	}
	if strings.Contains(string(s.store.raw), key) {
		t.Error("clé API en clair dans la base")
	}
	if _, out := c.call("GET", "/api/state", nil); strings.Contains(fmt.Sprint(out["keys"]), hashToken(key)) {
		t.Error("empreinte de la clé envoyée à l'interface")
	}
	if code, body := post(t, srv.URL, key, "", "", oldInit); code != 200 || !strings.Contains(body, "2025-06-18") {
		t.Errorf("ancien protocole : %d %s", code, body)
	}
	if code, body := post(t, srv.URL, key, "", "2025-06-18", oldList); code != 200 || !strings.Contains(body, "renew_certificate") {
		t.Errorf("ancien protocole : %d %s", code, body)
	}
	if code, _ := post(t, srv.URL, key, srv.URL, "2025-06-18", oldList); code != 200 {
		t.Errorf("même origine refusée : %d", code)
	}
	for _, o := range []string{"https://piege.exemple", "null"} {
		if code, _ := post(t, srv.URL, key, o, "2025-06-18", oldList); code != 403 {
			t.Errorf("origine %s : %d", o, code)
		}
	}
	for _, k := range []string{key + "x", key[:len(key)-1], keyPrefix, "x"} {
		if code, _ := post(t, srv.URL, k, "", "", oldInit); code != 401 {
			t.Errorf("clé %q : %d", k, code)
		}
	}
	// Une clé API n'ouvre que l'accès MCP, pas l'interface ni les agents.
	for _, p := range []string{"/api/state", "/agent/v1/check"} {
		r := httptest.NewRequest("GET", p, nil)
		r.Header.Set("Authorization", "Bearer "+key)
		w := httptest.NewRecorder()
		if c.h.ServeHTTP(w, r); w.Code != 401 {
			t.Errorf("%s avec une clé API : %d", p, w.Code)
		}
	}

	s.store.Update(func(d *DB) error { d.APIKeys[0].ExpiresAt = time.Now().Add(-time.Second); return nil })
	if code, _ := post(t, srv.URL, key, "", "", oldInit); code != 401 {
		t.Errorf("clé expirée : %d", code)
	}
	s.store.Update(func(d *DB) error { d.APIKeys[0].ExpiresAt = time.Now().Add(time.Hour); return nil })
	if code, out := c.call("DELETE", "/api/keys/"+s.store.View().APIKeys[0].ID, nil); code != 200 {
		t.Error(out)
	}
	if code, _ := post(t, srv.URL, key, "", "", oldInit); code != 401 {
		t.Errorf("clé supprimée : %d", code)
	}
}

func TestMCPTools(t *testing.T) {
	s, c := newTest(t)
	srv := httptest.NewServer(c.h)
	defer srv.Close()

	ca, caKey, _ := pki.NewCA("Test")
	k, _ := pki.NewKey("ecdsa")
	leaf, _ := pki.Sign(ca, caKey, k.Public(), []string{"www.exemple.fr"}, 10)
	kp, _ := pki.KeyPEM(k)
	code, out := c.call("POST", "/api/certs/import", map[string]any{"name": "site", "pem": pki.CertPEM(leaf), "key": kp})
	if code != 200 {
		t.Fatal(out)
	}
	id := out["id"].(string)
	c.call("POST", "/api/certs/csr", map[string]any{"name": "attente", "domains": []string{"csr.exemple.fr"}})
	s.store.Update(func(d *DB) error {
		d.Agents["a1"] = &Agent{ID: "a1", Name: "SRV-WEB", OS: "linux", Version: proto.AgentVersion, SecretHash: "EMPREINTE-AGENT", LastSeen: time.Now()}
		d.Agents["a2"] = &Agent{ID: "a2", Name: "SRV-MUET", OS: "linux", SecretHash: "EMPREINTE-AGENT", LastSeen: time.Now().Add(-48 * time.Hour)}
		d.Deployments["d1"] = &Deployment{ID: "d1", CertID: id, AgentID: "a1", Kind: "nginx", Status: "failed", Message: "nginx introuvable", Params: map[string]string{"cert_path": "/etc/ssl/a.pem"}}
		d.PFXPassEnc = "MOTDEPASSE-PFX"
		d.Mail = &MailSettings{Host: "smtp.exemple.fr", PassEnc: "MOTDEPASSE-SMTP"}
		d.Tokens = append(d.Tokens, Token{"EMPREINTE-JETON", time.Now().Add(time.Hour)})
		return nil
	})
	s.disco.update(func(d *discoveryData) {
		d.Agents["a1"] = &discoveryReport{At: time.Now(), Certs: []foundCert{
			{Fingerprint: "inconnu", Name: "ancien.exemple.fr", NotAfter: time.Now().Add(72 * time.Hour), Places: []proto.Place{{Kind: "file", Where: "/etc/ssl/vieux.pem"}}},
			{Fingerprint: s.store.View().Certificates[id].Current().Fingerprint, Name: "deja-gere"}}}
	})

	reads := []string{"get_certificate", "get_overview", "list_certificates", "list_discovered_certificates", "list_events", "list_installations", "list_servers", "list_sources"}
	operator := []string{"renew_certificate", "request_certificate", "retry_installation", "run_discovery", "set_renewal"}
	admin := []string{"list_trash", "restore_certificate", "trash_certificate", "update_agents"}
	want := map[string][]string{"reader": reads, "operator": slices.Concat(reads, operator), "admin": slices.Concat(reads, operator, admin)}
	ai := map[string]*mcp.ClientSession{}
	for r, tools := range want {
		ai[r] = connectAI(t, srv.URL, newKey(t, c, r, r, testPw))
		slices.Sort(tools)
		if got := toolNames(t, ai[r]); !slices.Equal(got, tools) {
			t.Errorf("outils du rôle %s : %v", r, got)
		}
	}
	for r, tools := range map[string][]string{"reader": slices.Concat(operator, admin), "operator": admin} {
		for _, n := range tools {
			if out, ok := ask(t, ai[r], n, map[string]any{"certificate": "site", "id": "x", "installation_id": "d1", "servers": []string{"SRV-WEB"}}); ok {
				t.Errorf("%s permis au rôle %s : %s", n, r, out)
			}
		}
	}

	// Aucune réponse ne contient un secret, même chiffré ou sous forme d'empreinte.
	db := s.store.View()
	secrets := []string{"PRIVATE KEY", "EMPREINTE-", "MOTDEPASSE-", db.AdminHash, db.Certificates[id].Current().KeyEnc}
	for _, x := range db.Certificates {
		if x.PendingKey != "" {
			secrets = append(secrets, x.PendingKey)
		}
	}
	for _, x := range db.APIKeys {
		secrets = append(secrets, x.Hash)
	}
	if len(secrets) != 9 {
		t.Fatal(len(secrets))
	}
	all := ""
	for _, n := range append(slices.Clone(reads), "list_trash") {
		args := map[string]any{}
		if n == "get_certificate" {
			args["certificate"] = "SITE"
		}
		out, ok := ask(t, ai["admin"], n, args)
		if !ok || !json.Valid([]byte(out)) {
			t.Errorf("%s : %s", n, out)
		}
		all += out
	}
	for _, x := range secrets {
		if strings.Contains(all, x) {
			t.Errorf("secret donné à l'IA : %.20s", x)
		}
	}
	for _, x := range []string{"nginx introuvable", "SRV-MUET", "ancien.exemple.fr", "/etc/ssl/vieux.pem", `"days_left":9`} {
		if !strings.Contains(all, x) {
			t.Errorf("absent des réponses : %s", x)
		}
	}
	if out, _ := ask(t, ai["admin"], "list_discovered_certificates", nil); strings.Contains(out, "deja-gere") {
		t.Error("certificat géré présenté comme non géré")
	}
	if out, _ := ask(t, ai["reader"], "list_certificates", map[string]any{"expires_within_days": 5}); strings.Contains(out, "site") {
		t.Error(out)
	}

	// Actions : mêmes règles que l'interface, et une trace dans le journal.
	if out, ok := ask(t, ai["admin"], "trash_certificate", map[string]any{"certificate": "site"}); ok || !strings.Contains(out, "encore déployé") {
		t.Error(out)
	}
	if out, ok := ask(t, ai["operator"], "retry_installation", map[string]any{"installation_id": "d1"}); !ok || s.store.View().Deployments["d1"].Status != "pending" {
		t.Error(out)
	}
	if out, ok := ask(t, ai["operator"], "set_renewal", map[string]any{"certificate": "site", "auto_renew": true}); ok {
		t.Error(out)
	}
	if out, ok := ask(t, ai["admin"], "trash_certificate", map[string]any{"certificate": "attente"}); !ok {
		t.Error(out)
	}
	for tid := range s.store.View().Trash {
		if out, ok := ask(t, ai["admin"], "restore_certificate", map[string]any{"id": tid}); !ok {
			t.Error(out)
		}
	}
	journal := fmt.Sprint(s.store.View().Events)
	for _, x := range []string{`Clé API "admin", depuis 127.0.0.1 : trash_certificate attente`, `Clé API "operator", depuis 127.0.0.1 : retry_installation site / SRV-WEB`, "Certificat attente restauré"} {
		if !strings.Contains(journal, x) {
			t.Errorf("absent du journal : %s", x)
		}
	}

	// Un certificat tout juste obtenu n'est pas redemandé, et une IA qui boucle est arrêtée.
	s.store.Update(func(d *DB) error { x := d.Certificates[id]; x.Source, x.Issuer = "issuer", "absente"; return nil })
	if out, ok := ask(t, ai["admin"], "renew_certificate", map[string]any{"certificate": "site"}); ok || !strings.Contains(out, "24 heures") {
		t.Error(out)
	}
	last, ok := "", true
	for range maxKeyActions + 1 {
		last, ok = ask(t, ai["operator"], "retry_installation", map[string]any{"installation_id": "d1"})
	}
	if ok || !strings.Contains(last, fmt.Sprint(maxKeyActions)+" par heure") {
		t.Error("actions non limitées : ", last)
	}
	if _, ok := ask(t, ai["operator"], "get_overview", nil); !ok {
		t.Error("la lecture doit rester possible")
	}
}

// La clé d'un compte de l'annuaire disparaît avec ses droits d'administrateur.
func TestMCPDirectoryOwner(t *testing.T) {
	s, local := newTest(t)
	srv := httptest.NewServer(local.h)
	defer srv.Close()
	ad := newFakeAD(t)
	for _, n := range []string{"alice", "bob", "carl"} {
		ad.set(n, func(u *fakeUser) { u.group = gAdmin })
	}
	link := func() {
		if code, out := local.call("POST", "/api/ldap", ad.settings(map[string]any{"operatorGroup": "Certs-Operateurs"})); code != 200 {
			t.Fatal(out)
		}
	}
	link()
	keys := map[string]string{}
	for _, n := range []string{"alice", "bob", "carl"} {
		c := &testClient{t: t, h: local.h}
		enroll(t, c, n)
		keys[n] = newKey(t, c, "IA de "+n, "admin", "secret")
		c.call("POST", "/api/logout", nil) // la clé est suivie même sans session ouverte
	}
	mine := newKey(t, local, "IA locale", "reader", testPw)
	check := func(step string, want map[string]int) {
		t.Helper()
		for n, code := range want {
			k := keys[n]
			if n == "local" {
				k = mine
			}
			if got, _ := post(t, srv.URL, k, "", "", oldInit); got != code {
				t.Errorf("%s, %s : %d", step, n, got)
			}
		}
	}
	check("au départ", map[string]int{"alice": 200, "bob": 200, "carl": 200, "local": 200})
	ad.set("alice", func(u *fakeUser) { u.group = gOper })
	ad.set("bob", func(u *fakeUser) { u.disabled = true })
	s.recheckAccounts()
	check("droits retirés", map[string]int{"alice": 401, "bob": 401, "carl": 200, "local": 200})

	ad.mu.Lock()
	ad.down = true
	ad.mu.Unlock()
	s.recheckAccounts()
	check("annuaire en panne", map[string]int{"carl": 200})
	s.auth.mu.Lock()
	s.auth.started = time.Now().Add(-9 * time.Hour)
	for k := range s.auth.owners {
		s.auth.owners[k] = time.Now().Add(-9 * time.Hour)
	}
	s.auth.mu.Unlock()
	check("annuaire en panne depuis 9 heures", map[string]int{"carl": 401, "local": 200})
	ad.mu.Lock()
	ad.down = false
	ad.mu.Unlock()
	s.recheckAccounts()
	check("annuaire revenu", map[string]int{"carl": 200})
	local.call("DELETE", "/api/ldap", nil)
	check("annuaire retiré", map[string]int{"carl": 401, "local": 200})
	if n := len(s.store.View().APIKeys); n != 1 {
		t.Errorf("%d clés restantes", n)
	}
}
