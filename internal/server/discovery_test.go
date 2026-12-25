package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"certmanager/internal/pki"
	"certmanager/internal/proto"
)

func TestExpand(t *testing.T) {
	list := func(ports []int, targets ...string) string {
		a, err := expand(&networkTargets{targets, ports})
		if err != nil {
			return "erreur"
		}
		var out []string
		for _, x := range a {
			out = append(out, net.JoinHostPort(x.host, x.port))
		}
		return strings.Join(out, " ")
	}
	for _, c := range []struct{ target, want string }{
		{"192.0.2.9/30", "192.0.2.9:443 192.0.2.10:443"},
		{"192.0.2.1/32", "192.0.2.1:443"},
		{"https://WWW.exemple.fr/page", "www.exemple.fr:443"},
		{"www.exemple.fr:8443", "www.exemple.fr:8443"},
		{"2001:db8::1", "[2001:db8::1]:443"},
		{"[2001:db8::1]:636", "[2001:db8::1]:636"},
		{"10.0.0.0/8", "erreur"},
		{"2001:db8::/64", "erreur"},
		{"255.255.255.254/31", "255.255.255.254:443 255.255.255.255:443"},
		{"a b", "erreur"},
		{"exemple.fr:99999", "erreur"},
		{"*.exemple.fr", "erreur"},
	} {
		if got := list([]int{443}, c.target); got != c.want {
			t.Errorf("%s : %s", c.target, got)
		}
	}
	if got := list([]int{443, 636}, "192.0.2.1", "192.0.2.1/32"); got != "192.0.2.1:443 192.0.2.1:636" {
		t.Errorf("doublons : %s", got)
	}
}

func TestDiscovery(t *testing.T) {
	s, c := newTest(t)
	ca, caKey, _ := pki.NewCA("Test")
	key, _ := pki.NewKey("ecdsa")
	leaf, _ := pki.Sign(ca, caKey, key.Public(), []string{"www.exemple.fr"}, 90)
	other, _ := pki.Sign(ca, caKey, key.Public(), []string{"vieux.exemple.fr"}, 5)
	kp, _ := pki.KeyPEM(key)
	if code, out := c.call("POST", "/api/certs/import", map[string]any{"name": "site", "pem": pki.CertPEM(leaf), "key": kp}); code != 200 {
		t.Fatal(out)
	}
	s.store.Update(func(d *DB) error {
		d.Agents["n"] = &Agent{ID: "n", Name: "neuf", Version: "1.2.0", SecretHash: hashToken("s"), LastSeen: time.Now()}
		d.Agents["v"] = &Agent{ID: "v", Name: "vieux", Version: "1.0.0", SecretHash: hashToken("s"), LastSeen: time.Now()}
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
	request := func() int {
		var r proto.SyncResponse
		agent("/agent/v1/sync", proto.SyncRequest{Version: "1.2.0"}, &r)
		return r.Discover
	}
	view := func() (n, v map[string]any) {
		_, out := c.call("GET", "/api/state?discovery", nil)
		for _, x := range out["discovery"].(map[string]any)["agents"].([]any) {
			if a := x.(map[string]any); a["agent"] == "n" {
				n = a
			} else {
				v = a
			}
		}
		return
	}
	if request() != 1 {
		t.Fatal("première analyse non demandée")
	}
	port := []proto.Place{{Kind: "port", Where: "port 443", Detail: "nginx"}}
	if code := agent("/agent/v1/discovery", proto.Discovery{Request: 1, Certs: []proto.FoundCert{{DER: leaf.Raw, Places: port}, {DER: other.Raw, Places: port}, {DER: []byte("x")}}}, nil); code != 200 {
		t.Fatal(code)
	}
	n, v := view()
	certs := n["certs"].([]any)
	if len(certs) != 2 || certs[0].(map[string]any)["certId"] == "" || certs[1].(map[string]any)["certId"] != "" || n["pending"] == true {
		t.Errorf("%v", n)
	}
	if v["supported"] == true || v["pending"] == true {
		t.Errorf("agent ancien : %v", v)
	}
	c.call("POST", "/api/discovery/run", nil)
	if n, _ = view(); n["pending"] != true || request() != 2 {
		t.Error("nouvelle analyse non demandée")
	}
	if openDiscovery(s.store.conn).request("n") != 2 {
		t.Error("inventaire perdu au redémarrage")
	}
	c.call("DELETE", "/api/agents/n", nil)
	if s.disco.data.Agents["n"] != nil {
		t.Error("inventaire gardé après le retrait du serveur")
	}
	if _, err := s.store.conn.Exec("UPDATE discovery SET data = '{'"); err != nil {
		t.Fatal(err)
	}
	if openDiscovery(s.store.conn).request("n") != 1 {
		t.Error("un inventaire illisible doit repartir de zéro")
	}
	if r := httptest.NewRecorder(); true {
		c.h.ServeHTTP(r, httptest.NewRequest("POST", "/agent/v1/discovery", nil))
		if r.Code != 401 {
			t.Error("rapport accepté sans authentification")
		}
	}
}

func TestScanNetwork(t *testing.T) {
	web := httptest.NewTLSServer(nil)
	defer web.Close()
	// Bureau à distance : un échange en clair précède TLS. Le port 3389 doit être libre sur la machine.
	rdp, err := net.Listen("tcp", "127.0.0.1:3389")
	if err != nil {
		t.Skip(err)
	}
	defer rdp.Close()
	go func() {
		c, err := rdp.Accept()
		if err != nil {
			return
		}
		io.ReadFull(c, make([]byte, 19))
		c.Write([]byte{3, 0, 0, 19, 14, 0xd0, 0, 0, 0, 0, 0, 2, 0, 8, 0, 1, 0, 0, 0})
		up, err := net.Dial("tcp", web.Listener.Addr().String())
		if err != nil {
			return
		}
		go io.Copy(up, c)
		io.Copy(c, up)
	}()
	addr := web.Listener.Addr().String()
	s, _ := newTest(t)
	rep := s.scanNetwork(context.Background(), &networkTargets{[]string{addr, "127.0.0.1:3389", "127.0.0.1:1"}, []int{443}})
	if len(rep.Certs) != 1 || len(rep.Certs[0].Places) != 2 || len(rep.Notes) != 1 || !strings.Contains(rep.Notes[0], "refusée") {
		t.Errorf("%+v", rep)
	}
}
