package server

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"certmanager/internal/proto"
)

// fakeAgent suit le ticket comme le vrai : copier la valeur revient à cloner la machine.
type fakeAgent struct {
	id   proto.Identity
	ip   string
	n    *int
	last string
}

func (f *fakeAgent) sync(c *testClient) int {
	if f.id.Next == "" {
		*f.n++
		f.id.Next = "t" + string(rune('A'+*f.n/26)) + string(rune('a'+*f.n%26))
	}
	id := f.id
	code, out := agentFrom(c, f.ip, "POST", syncPath, proto.SyncRequest{Version: proto.AgentVersion, Machine: &id})
	if f.last = out; code == 200 {
		f.id.Ticket, f.id.Next = f.id.Next, ""
	}
	return code
}

func cloneSetup(t *testing.T) (*Server, *testClient, *fakeAgent, func(...int) []alert) {
	s, c := newTest(t)
	s.store.Update(func(d *DB) error {
		d.Agents["n"] = &Agent{ID: "n", Name: "web", OS: "linux", SecretHash: hashToken("s")}
		return nil
	})
	f := &fakeAgent{id: proto.Identity{MachineID: "m1", MACs: []string{"a", "b"}, Host: "web", IntervalSec: 60}, ip: "192.0.2.1", n: new(int)}
	drain := func(want ...int) (out []alert) {
		t.Helper()
		for len(s.notifyCh) > 0 {
			out = append(out, <-s.notifyCh)
		}
		if len(want) > 0 && len(out) != want[0] {
			t.Errorf("%d alerte(s), %d attendue(s) : %+v", len(out), want[0], out)
		}
		return
	}
	drain()
	return s, c, f, drain
}

func want(t *testing.T, got, code int, what string) {
	t.Helper()
	if got != code {
		t.Errorf("%s : %d au lieu de %d", what, got, code)
	}
}

func silence(s *Server, d time.Duration) {
	s.store.Update(func(db *DB) error { db.Agents["n"].Machine.Seen = time.Now().Add(-d); return nil })
}

func clones(s *Server) []Clone { return s.store.View().Agents["n"].Clones }

func TestCloneOtherHardware(t *testing.T) {
	s, c, a, alerts := cloneSetup(t)
	addTestCert(t, c, "www.exemple.fr")
	cert := ""
	for cert = range s.store.View().Certificates {
	}
	code, out := c.call("POST", "/api/deployments", map[string]any{"certId": cert, "agentId": "n", "kind": "files", "params": map[string]string{"combined_path": "/etc/ssl/a.pem"}, "force": true})
	want(t, code, 200, "déploiement")
	bundle := func(f *fakeAgent) int {
		t.Helper()
		r := agentRequest(f.ip, "GET", "/agent/v1/deployments/"+out["id"].(string)+"/bundle", nil)
		r.Header.Set(proto.TicketHeader, f.id.Ticket)
		w := httptest.NewRecorder()
		c.h.ServeHTTP(w, r)
		return w.Code
	}
	want(t, a.sync(c), 200, "premier passage")
	want(t, bundle(a), 200, "certificat de l'originale")
	alerts()

	b := *a // clone Proxmox : même machine-id, autre carte réseau ; il se connecte le premier
	b.id.MACs, b.id.Host, b.ip = []string{"z"}, "web-copie", "192.0.2.2"
	seen := s.store.View().Agents["n"].LastSeen
	want(t, b.sync(c), 409, "clone")
	if strings.Contains(b.last, "deployments") || !strings.Contains(b.last, "copie") {
		t.Error(b.last)
	}
	if x := alerts(1); !strings.Contains(x[0].msg, "web-copie") {
		t.Error(x)
	}
	x := s.store.View().Agents["n"]
	if !x.LastSeen.Equal(seen) || x.address() != "192.0.2.1" {
		t.Error("le clone passe pour l'originale")
	}
	for range 3 {
		want(t, a.sync(c), 200, "originale")
		want(t, b.sync(c), 409, "clone")
		want(t, bundle(a), 200, "certificat de l'originale")
		want(t, bundle(&b), 409, "certificat du clone")
	}
	alerts(0)
	if len(clones(s)) != 1 {
		t.Errorf("%+v", clones(s))
	}
	silence(s, 48*time.Hour) // même si l'originale est éteinte
	want(t, b.sync(c), 409, "clone seul")

	// Un ancien agent, ou une demande sans ticket, ne contourne pas le contrôle.
	for _, p := range []string{"/agent/v1/check", "/agent/v1/deployments/" + out["id"].(string) + "/bundle"} {
		if code, _ := agentFrom(c, b.ip, "GET", p, nil); code != 409 {
			t.Error(p, code)
		}
	}
	if code, _ := agentFrom(c, b.ip, "POST", syncPath, proto.SyncRequest{Version: "1.20.0"}); code != 409 {
		t.Error("agent 1.20 admis")
	}

	// Relier la copie à part efface son avertissement.
	_, tok := c.call("POST", "/api/tokens", nil)
	line, _ := json.Marshal(tok)
	_, line2, _ := strings.Cut(string(line), "--token ")
	token, _, _ := strings.Cut(line2, " ")
	if code, body := agentFrom(c, b.ip, "POST", "/agent/v1/enroll", proto.EnrollRequest{Token: token, Name: "web-copie", OS: "linux", Machine: &b.id}); code != 200 {
		t.Fatal(body)
	}
	for _, x := range clones(s) {
		if !x.Old {
			t.Errorf("%+v", x)
		}
	}
}

func TestCloneConfirm(t *testing.T) {
	s, c, a, alerts := cloneSetup(t)
	want(t, a.sync(c), 200, "")
	a.id.MACs = []string{"b", "c"} // une carte remplacée sur deux
	want(t, a.sync(c), 200, "carte ajoutée")
	a.id.MACs = nil // illisible cette fois-ci
	want(t, a.sync(c), 200, "cartes illisibles")
	old := *a
	a.id.MACs = []string{"neuve"}
	want(t, a.sync(c), 409, "toutes les cartes changées")
	alerts(1)
	_, out := c.call("GET", "/api/state", nil)
	v := out["agents"].([]any)[0].(map[string]any)["clones"].([]any)[0].(map[string]any)
	if v["waiting"] != false || v["host"] != "web" {
		t.Error(v)
	}
	if code, _ := c.call("POST", "/api/agents/n/machine", map[string]any{"clone": "faux"}); code != 404 {
		t.Error(code)
	}
	if code, out := c.call("POST", "/api/agents/n/machine", map[string]any{"clone": v["id"]}); code != 200 {
		t.Fatal(out)
	}
	want(t, a.sync(c), 200, "machine confirmée")
	want(t, a.sync(c), 200, "machine confirmée")
	old.id.MACs = []string{"c"}
	want(t, old.sync(c), 409, "ancienne machine")
	if len(clones(s)) != 1 {
		t.Error(clones(s))
	}
}

// Une copie identique en tout point ne se distingue que par le ticket.
func TestCloneSameHardware(t *testing.T) {
	s, c, a, alerts := cloneSetup(t)
	want(t, a.sync(c), 200, "")
	b := *a
	want(t, a.sync(c), 200, "originale")
	want(t, b.sync(c), 409, "copie")
	alerts(0) // peut-être un instantané restauré
	want(t, a.sync(c), 200, "originale")
	want(t, b.sync(c), 409, "copie")
	alerts(1) // les deux sont en marche
	silence(s, time.Hour)
	want(t, b.sync(c), 409, "copie, une fois l'originale éteinte")
	want(t, a.sync(c), 200, "originale rallumée")
	alerts(0)
}

func TestSnapshotRestored(t *testing.T) {
	s, c, a, alerts := cloneSetup(t)
	want(t, a.sync(c), 200, "")
	snap := *a
	for range 3 {
		want(t, a.sync(c), 200, "")
	}
	want(t, snap.sync(c), 409, "juste après la restauration")
	silence(s, 5*time.Minute)
	want(t, snap.sync(c), 409, "trop tôt")
	silence(s, 11*time.Minute)
	want(t, snap.sync(c), 200, "machine restaurée")
	want(t, snap.sync(c), 200, "machine restaurée")
	if alerts(0); len(clones(s)) != 0 {
		t.Error(clones(s))
	}
	// Certmanager restauré : tous les agents sont en avance sur lui.
	m := *s.store.View().Agents["n"].Machine
	want(t, snap.sync(c), 200, "")
	m.Seen = time.Now().Add(-20 * time.Hour)
	want(t, snap.sync(c), 200, "")
	s.store.Update(func(d *DB) error { d.Agents["n"].Machine = &m; return nil })
	want(t, snap.sync(c), 200, "serveur restauré")
	alerts(0)
}

func TestLostReply(t *testing.T) {
	_, c, a, alerts := cloneSetup(t)
	want(t, a.sync(c), 200, "")
	lost := *a
	lost.id.Next = "perdu"
	again := lost
	want(t, lost.sync(c), 200, "")
	want(t, again.sync(c), 200, "réponse perdue, même demande")
	want(t, again.sync(c), 200, "suite")
	alerts(0)
}

func TestCloneLimits(t *testing.T) {
	s, c, a, alerts := cloneSetup(t)
	want(t, a.sync(c), 200, "")
	for range 30 {
		b := *a
		b.id.MachineID = "autre"
		want(t, b.sync(c), 409, "")
	}
	if alerts(maxClones); len(clones(s)) != maxClones {
		t.Error(len(clones(s)))
	}
	s.store.Update(func(d *DB) error {
		for i := range d.Agents["n"].Clones {
			d.Agents["n"].Clones[i].Seen = time.Now().Add(-25 * time.Hour)
		}
		return nil
	})
	want(t, a.sync(c), 200, "")
	if len(clones(s)) != 0 {
		t.Error("copies jamais oubliées")
	}
}

// La commande « Relier à nouveau » est la même pour toutes les machines : une copie ne doit pas en profiter.
func TestCloneRelink(t *testing.T) {
	s, c, a, _ := cloneSetup(t)
	want(t, a.sync(c), 200, "")
	s.store.Update(func(d *DB) error {
		st := d.serverCA()
		st.Relink = append(st.Relink, Token{hashToken("code"), time.Now().Add(time.Hour)})
		d.ServerCA = &st
		return nil
	})
	relink := func(f fakeAgent) int {
		code, _ := agentFrom(c, f.ip, "POST", "/agent/v1/relink", proto.RelinkRequest{Token: "code", Version: proto.AgentVersion, Machine: &f.id})
		return code
	}
	b := *a
	b.id.MACs = []string{"z"}
	want(t, relink(b), 409, "copie")
	want(t, relink(*a), 200, "originale")
	if s.store.View().Agents["n"].Machine != nil {
		t.Error("l'ancienne machine de référence est restée")
	}
}
