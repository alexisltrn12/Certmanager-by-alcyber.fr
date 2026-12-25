package server

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"certmanager/internal/pki"
	"certmanager/internal/proto"
)

func TestSites(t *testing.T) {
	s, c := newTest(t)
	ca, caKey, _ := pki.NewCA("Test")
	key, _ := pki.NewKey("ecdsa")
	kp, _ := pki.KeyPEM(key)
	add := func(name string, domains ...string) string {
		leaf, _ := pki.Sign(ca, caKey, key.Public(), domains, 90)
		code, out := c.call("POST", "/api/certs/import", map[string]any{"name": name, "pem": pki.CertPEM(leaf), "key": kp})
		if code != 200 {
			t.Fatal(out)
		}
		return out["id"].(string)
	}
	good, wrong := add("bon", "www.exemple.fr", "exemple.fr"), add("autre", "autre.exemple.fr")
	old, _ := pki.Sign(ca, caKey, key.Public(), []string{"www.exemple.fr", "exemple.fr"}, 20)
	s.store.Update(func(d *DB) error {
		d.Agents["n"] = &Agent{ID: "n", Name: "web", Version: "1.18.0", SecretHash: hashToken("s"), LastSeen: time.Now()}
		d.Issuers = append(d.Issuers, ManagedIssuer{Name: "essai", Staging: true})
		return nil
	})
	agent := func(path string, in, out any) int {
		b, _ := json.Marshal(in)
		r := httptest.NewRequest("POST", path, bytes.NewReader(b))
		r.Header.Set("Authorization", "Bearer n.s")
		w := httptest.NewRecorder()
		c.h.ServeHTTP(w, r)
		if out != nil {
			json.Unmarshal(w.Body.Bytes(), out)
		}
		return w.Code
	}
	served := func(version string) []proto.Deployment {
		var r proto.SyncResponse
		agent("/agent/v1/sync", proto.SyncRequest{Version: version}, &r)
		return r.Deployments
	}
	site := func(id, cert, crt string) proto.Site {
		return proto.Site{ID: id, Kind: "nginx", Names: []string{"www.exemple.fr", "exemple.fr"}, Listen: []string{"127.0.0.1:443"}, KeyType: "ecdsa", DER: old.Raw,
			Cert: cert, Key: "/etc/letsencrypt/live/x/privkey.pem", NewCert: crt, NewKey: "/etc/nginx/ssl/x.key",
			Edits: []proto.Edit{{File: "/etc/nginx/conf.d/x.conf", Line: 3, Before: "a", After: "b"}}}
	}
	const oldCert, newCert = "/etc/letsencrypt/live/x/fullchain.pem", "/etc/nginx/ssl/x.crt"
	odd := site("bizarre", "/etc/a.pem", "/etc/nginx/ssl/a b.crt")
	refused := site("refus", "/etc/b.pem", "/etc/nginx/ssl/b.crt")
	refused.Problem = "configuration inhabituelle"
	if code := agent("/agent/v1/discovery", proto.Discovery{Request: 1, Sites: []proto.Site{site("abc", oldCert, newCert), odd, refused}}, nil); code != 200 {
		t.Fatal(code)
	}
	if n := s.manageable(s.store.View(), "n"); n != 1 {
		t.Errorf("%d sites proposés", n)
	}
	manage := func(siteID, certID, issuer string) (int, string, string) {
		code, out := c.call("POST", "/api/sites/manage", map[string]any{"agentId": "n", "siteId": siteID, "certId": certID, "issuer": issuer})
		id, _ := out["id"].(string)
		msg, _ := out["error"].(string)
		return code, id, msg
	}

	// Ce qui est refusé ne laisse aucune installation.
	for _, x := range [][3]string{{"inconnu", good, ""}, {"", good, ""}, {"bizarre", good, ""}, {"refus", good, ""}, {"abc", wrong, ""}, {"abc", "inconnu", ""}, {"abc", "", ""}, {"abc", "", "essai"}, {"abc", "", "inconnue"}} {
		if code, _, _ := manage(x[0], x[1], x[2]); code == 200 {
			t.Errorf("accepté : %v", x)
		}
	}
	s.store.Update(func(d *DB) error { d.Certificates[good].Issuer = "essai"; return nil })
	if code, _, _ := manage("abc", good, ""); code == 200 {
		t.Error("certificat d'essai accepté")
	}
	s.store.Update(func(d *DB) error { d.Certificates[good].Issuer = ""; d.Agents["n"].Version = "1.17.0"; return nil })
	if code, _, _ := manage("abc", good, ""); code == 200 {
		t.Error("agent trop ancien accepté")
	}
	s.store.Update(func(d *DB) error { d.Agents["n"].Version = "1.18.0"; return nil })
	as(s, "u", "olga", roleOperator)
	if code, _, _ := manage("abc", good, ""); code != 403 {
		t.Errorf("opérateur : %d", code)
	}
	as(s, "", "admin", roleAdmin)
	if n := len(s.store.View().Deployments); n != 0 {
		t.Fatalf("%d installations après des refus", n)
	}

	code, id, msg := manage("abc", good, "")
	if code != 200 {
		t.Fatal(msg)
	}
	if code, _, _ := manage("abc", good, ""); code == 200 {
		t.Error("site géré deux fois")
	}
	if len(served("1.17.0")) != 0 {
		t.Error("changement de site envoyé à un agent qui ne sait pas le faire")
	}
	list := served("1.18.0")
	if len(list) != 1 || list[0].Params["site_id"] != "abc" || list[0].Params["cert_path"] != newCert || list[0].Params["old_cert"] != oldCert {
		t.Fatalf("%+v", list)
	}
	version, get := list[0].VersionID, func() *Deployment { return s.store.View().Deployments[id] }
	report := func(ok bool) {
		t.Helper()
		if code := agent("/agent/v1/deployments/"+id+"/report", proto.Report{VersionID: version, Generation: get().Generation, OK: ok, Message: "m"}, nil); code != 200 {
			t.Fatal(code)
		}
	}

	// Un premier essai raté ne peut être relancé que par un administrateur, depuis l'interface.
	report(false)
	as(s, "u", "olga", roleOperator)
	if code, _ := c.call("POST", "/api/deployments/"+id+"/redeploy", nil); code != 403 {
		t.Errorf("relance par un opérateur : %d", code)
	}
	as(s, "", "admin", roleAdmin)
	srv := httptest.NewServer(c.h)
	defer srv.Close()
	ai := connectAI(t, srv.URL, newKey(t, c, "IA", "admin", testPw))
	for _, n := range toolNames(t, ai) {
		if strings.Contains(n, "site") || strings.Contains(n, "undo") {
			t.Errorf("outil %s offert à une IA", n)
		}
	}
	before := get().Generation
	if out, ok := ask(t, ai, "retry_installation", map[string]any{"installation_id": id}); ok || !strings.Contains(out, "administrateur") {
		t.Errorf("relance par une IA : %s", out)
	}
	if get().Generation != before {
		t.Error("première installation relancée par une IA")
	}
	if code, _ := c.call("POST", "/api/deployments/"+id+"/undo", nil); code == 200 {
		t.Error("retour accepté alors que rien n'a changé")
	}
	if code, id, msg = manage("abc", good, ""); code != 200 {
		t.Fatal(msg)
	}
	if n := len(s.store.View().Deployments); n != 1 {
		t.Fatalf("%d installations après un nouvel essai", n)
	}

	// Installé, puis remis comme avant : un échec garde l'installation, une réussite la retire.
	report(true)
	if n := s.manageable(s.store.View(), "n"); n != 0 {
		t.Error("site géré encore proposé")
	}
	// Ancien certificat supprimé de la machine : plus de retour possible, jusqu'à ce qu'il revienne.
	for _, gone := range []bool{true, false} {
		in := proto.SyncRequest{Version: "1.20.0"}
		if gone {
			in.OldGone = []string{id, "inconnu"}
		}
		agent("/agent/v1/sync", in, nil)
		if get().OldGone != gone {
			t.Errorf("ancien certificat absent : %v, attendu %v", get().OldGone, gone)
		}
		if code, _ := c.call("POST", "/api/deployments/"+id+"/undo", nil); gone && (code == 200 || get().Params["undo"] != "") {
			t.Error("retour accepté sans ancien certificat")
		} else if !gone && code != 200 {
			t.Error("retour refusé alors que l'ancien certificat est là")
		}
	}
	report(false)
	for _, ok := range []bool{false, true} {
		if code, out := c.call("POST", "/api/deployments/"+id+"/undo", nil); code != 200 {
			t.Fatal(out)
		}
		if code, _ := c.call("POST", "/api/deployments/"+id+"/redeploy", nil); code == 200 {
			t.Error("relance acceptée pendant un retour")
		}
		if l := served("1.18.0"); len(l) != 1 || l[0].Params["undo"] == "" {
			t.Fatalf("%+v", l)
		}
		report(ok)
		if d := get(); ok != (d == nil) {
			t.Fatalf("après un retour (%v) : %+v", ok, d)
		} else if d != nil && (d.Params["undo"] != "" || d.Status != "failed" || d.AppliedID != version) {
			t.Fatalf("%+v", d)
		}
	}
	if s.store.View().Certificates[good] == nil {
		t.Error("certificat perdu avec le retour en arrière")
	}
}

// Un hôte et un conteneur peuvent partager le même certificat : chacun reste un site, avec sa propre installation.
func TestContainerSites(t *testing.T) {
	s, c := newTest(t)
	ca, caKey, _ := pki.NewCA("Test")
	key, _ := pki.NewKey("ecdsa")
	kp, _ := pki.KeyPEM(key)
	leaf, _ := pki.Sign(ca, caKey, key.Public(), []string{"a.fr"}, 90)
	_, out := c.call("POST", "/api/certs/import", map[string]any{"name": "a", "pem": pki.CertPEM(leaf), "key": kp})
	cert := out["id"].(string)
	s.store.Update(func(d *DB) error {
		d.Agents["n"] = &Agent{ID: "n", Name: "web", Version: "1.27.0", SecretHash: hashToken("s"), LastSeen: time.Now()}
		return nil
	})
	site := func(id, box, crt string) proto.Site {
		return proto.Site{ID: id, Kind: "nginx", Container: box, Names: []string{"a.fr"}, DER: leaf.Raw, Cert: "/le/a.crt", Key: "/le/a.key", NewCert: crt + ".crt", NewKey: crt + ".key"}
	}
	send := func(path string, in, out any) {
		b, _ := json.Marshal(in)
		r := httptest.NewRequest("POST", path, bytes.NewReader(b))
		r.Header.Set("Authorization", "Bearer n.s")
		w := httptest.NewRecorder()
		if c.h.ServeHTTP(w, r); w.Code != 200 {
			t.Fatal(w.Body)
		}
		if out != nil {
			json.Unmarshal(w.Body.Bytes(), out)
		}
	}
	send("/agent/v1/discovery", proto.Discovery{Request: 1, Sites: []proto.Site{site("h", "", "/ssl/a"), site("c1", "web1", "/le/b"), site("c2", "web2", "/le/c"), site("c3", "web3", "/le/c")}}, nil)
	for i, id := range []string{"c1", "h", "c2"} {
		if n := s.manageable(s.store.View(), "n"); n != 4-i {
			t.Errorf("%d sites proposés avant %s", n, id)
		}
		if code, out := c.call("POST", "/api/sites/manage", map[string]any{"agentId": "n", "siteId": id, "certId": cert}); code != 200 {
			t.Fatal(id, out)
		}
	}
	for _, id := range []string{"c1", "c3"} { // déjà géré, puis mêmes fichiers que c2
		if code, _ := c.call("POST", "/api/sites/manage", map[string]any{"agentId": "n", "siteId": id, "certId": cert}); code == 200 {
			t.Errorf("%s accepté", id)
		}
	}
	for version, want := range map[string]int{"1.26.0": 1, "1.27.0": 3} {
		var r proto.SyncResponse
		send("/agent/v1/sync", proto.SyncRequest{Version: version}, &r)
		boxes := 0
		for _, d := range r.Deployments {
			if d.Params["container"] != "" {
				boxes++
			}
		}
		if len(r.Deployments) != want || boxes != want-1 {
			t.Errorf("%s : %d installations, dont %d en conteneur", version, len(r.Deployments), boxes)
		}
	}
}

// Mailcow, par exemple : le certificat est écrit par une installation « Fichiers » dans un dossier que le conteneur monte.
func TestContainerFedByFiles(t *testing.T) {
	const pem = "/opt/mailcow/ssl/cert.pem"
	at := func(cert string) foundSite {
		return foundSite{Site: proto.Site{Kind: "nginx", Container: "mailcow-nginx-1", Cert: cert, Problem: "x"}}
	}
	for _, x := range []struct {
		why, kind, agent, cert string
		params                 map[string]string
		want                   bool
	}{
		{"fichiers", "files", "n", pem, nil, true},
		{"chemin à nettoyer", "files", "n", pem, map[string]string{"cert_path": "/opt/mailcow//ssl/cert.pem"}, true},
		{"autre machine", "files", "autre", pem, nil, false},
		{"autre fichier", "files", "n", "/opt/mailcow/ssl/b.pem", nil, false},
		{"fichier propre au conteneur", "files", "n", "mailcow-nginx-1:" + pem, nil, false},
		{"Nginx de la machine", "nginx", "n", pem, nil, false}, // il ne recharge pas celui du conteneur
		{"autre conteneur", "nginx", "n", pem, map[string]string{"cert_path": pem, "container": "web"}, false},
	} {
		if x.params == nil {
			x.params = map[string]string{"cert_path": pem}
		}
		db := &DB{Deployments: map[string]*Deployment{"d": {ID: "d", AgentID: x.agent, Kind: x.kind, Params: x.params}}}
		if v := sitesView(db, "n", &discoveryReport{Sites: []foundSite{at(x.cert)}}); (v[0].DeployID == "d") != x.want {
			t.Errorf("%s : %+v", x.why, v[0])
		}
	}
}
