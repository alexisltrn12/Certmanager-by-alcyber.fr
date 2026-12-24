package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"certmanager/internal/proto"
)

func agentRequest(ip, method, path string, in any) *http.Request {
	b, _ := json.Marshal(in)
	r := httptest.NewRequest(method, path, bytes.NewReader(b))
	r.RemoteAddr = ip + ":1234"
	if strings.Contains(ip, ":") {
		r.RemoteAddr = "[" + ip + "]:1234"
	}
	r.Header.Set("Authorization", "Bearer n.s")
	return r
}

func agentFrom(c *testClient, ip, method, path string, in any) (int, string) {
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, agentRequest(ip, method, path, in))
	return w.Code, w.Body.String()
}

func TestAgentAddress(t *testing.T) {
	s, c := newTest(t)
	s.store.Update(func(d *DB) error {
		d.Agents["n"] = &Agent{ID: "n", Name: "web", OS: "linux", SecretHash: hashToken("s")} // relié avant la 1.20
		return nil
	})
	for len(s.notifyCh) > 0 {
		<-s.notifyCh
	}
	from := func(ip string, alerts int) {
		t.Helper()
		if code, out := agentFrom(c, ip, "GET", "/agent/v1/check", nil); code != 200 {
			t.Fatal(out)
		}
		if n := len(s.notifyCh); n != alerts {
			t.Errorf("%s : %d alerte(s), %d attendue(s)", ip, n, alerts)
		}
		for len(s.notifyCh) > 0 {
			if a := <-s.notifyCh; !strings.Contains(a.msg, "192.0.2") && !strings.Contains(a.msg, "2001:db8") {
				t.Error(a.msg)
			}
		}
	}
	a := func() *Agent { return s.store.View().Agents["n"] }
	from("192.0.2.1", 0) // première adresse vue : la référence
	from("192.0.2.1", 0)
	from("192.0.2.9", 1)
	from("192.0.2.1", 0) // les deux alternent : une seule alerte
	from("192.0.2.9", 0)
	from("2001:db8::1", 1)
	from("2001:db8::2", 0) // même réseau
	if p := a().pendingAddresses(); len(p) != 2 || a().address() != "2001:db8::/64" {
		t.Errorf("%+v", a().Addresses)
	}
	_, out := c.call("GET", "/api/state", nil)
	if v := out["agents"].([]any)[0].(map[string]any); len(v["newAddresses"].([]any)) != 2 {
		t.Error(v)
	}
	if code, out := c.call("POST", "/api/agents/n/address", map[string]any{"ips": []string{"192.0.2.9", "203.0.113.1"}}); code != 200 {
		t.Fatal(out)
	}
	if p := a().pendingAddresses(); len(p) != 1 || p[0].IP != "2001:db8::/64" {
		t.Errorf("%+v", p)
	}
	s.store.Update(func(d *DB) error { d.Mail = &MailSettings{Off: true, AddressOff: true}; return nil })
	from("192.0.2.77", 0) // e-mail désactivé, mais avertissement dans l'interface
	if len(a().pendingAddresses()) != 2 {
		t.Error("adresse non signalée dans l'interface")
	}
	for i := range 20 {
		from("192.0.2."+string(rune('1'+i%9))+"0", 0)
	}
	if len(a().Addresses) > maxAddresses {
		t.Error("liste d'adresses sans limite")
	}
	if code, _ := agentFrom(c, "198.51.100.1", "GET", "/agent/v1/check", nil); code != 200 {
		t.Error(code)
	}
	r := httptest.NewRequest("GET", "/agent/v1/check", nil)
	r.RemoteAddr = "198.51.100.66:1"
	r.Header.Set("Authorization", "Bearer n.faux")
	c.h.ServeHTTP(httptest.NewRecorder(), r)
	if a().address() == "198.51.100.66" {
		t.Error("adresse notée sans le bon secret")
	}
}

// Un certificat expiré n'est ni programmé, ni relancé, ni remis à un agent, même ancien.
func TestExpiredInstall(t *testing.T) {
	s, c := newTest(t)
	addTestCert(t, c, "www.exemple.fr")
	id := ""
	for id = range s.store.View().Certificates {
	}
	s.store.Update(func(d *DB) error {
		d.Agents["n"] = &Agent{ID: "n", Name: "web", OS: "linux", SecretHash: hashToken("s")}
		return nil
	})
	in := map[string]any{"certId": id, "agentId": "n", "kind": "files", "params": map[string]string{"combined_path": "/etc/ssl/a.pem"}, "force": true}
	code, out := c.call("POST", "/api/deployments", in)
	if code != 200 {
		t.Fatal(out)
	}
	dep := out["id"].(string)
	last := func() string { e := s.store.View().Events; return e[len(e)-1].Message }
	if code, _ := c.call("POST", "/api/deployments/"+dep+"/redeploy", nil); code != 200 ||
		last() != "Nouvelle installation de www.exemple.fr sur web demandée par "+localAdmin {
		t.Error("relance non notée :", last())
	}
	if code, body := agentFrom(c, "192.0.2.1", "GET", "/agent/v1/deployments/"+dep+"/bundle", nil); code != 200 || !strings.Contains(body, "PRIVATE KEY") {
		t.Fatal(code)
	}
	s.store.Update(func(d *DB) error {
		d.Certificates[id].Versions[0].NotAfter = time.Now().Add(-time.Hour)
		return nil
	})
	n := len(s.store.View().Events)
	for range 2 {
		code, body := agentFrom(c, "192.0.2.1", "GET", "/agent/v1/deployments/"+dep+"/bundle", nil)
		if code != 400 || strings.Contains(body, "PRIVATE KEY") || !strings.Contains(body, "expiré") {
			t.Error(code, body)
		}
	}
	if x := s.store.View().Deployments[dep]; x.Status != "failed" || !strings.Contains(x.Message, "expiré") || len(s.store.View().Events) != n+1 {
		t.Errorf("%+v", x)
	}
	if code, _ := c.call("POST", "/api/deployments/"+dep+"/redeploy", nil); code != 400 {
		t.Error("relance acceptée", code)
	}
	in["params"] = map[string]string{"combined_path": "/etc/ssl/b.pem"}
	if code, _ := c.call("POST", "/api/deployments", in); code != 400 {
		t.Error("installation acceptée", code)
	}
	// L'agent continue d'être au courant de l'installation : il prendra la prochaine version.
	if _, body := agentFrom(c, "192.0.2.1", "POST", "/agent/v1/sync", proto.SyncRequest{Version: "1.18.0"}); !strings.Contains(body, dep) {
		t.Error(body)
	}
}
