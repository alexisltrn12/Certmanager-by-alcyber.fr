package agent

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"certmanager/internal/pki"
	"certmanager/internal/proto"
)

func TestTicket(t *testing.T) {
	c := &Config{dir: t.TempDir(), IntervalSec: 60}
	a := c.identity()
	if a.Ticket != "" || a.Next == "" || a.IntervalSec != 60 {
		t.Fatalf("%+v", a)
	}
	c.synced(errors.New("réponse perdue"))
	if b := (&Config{dir: c.dir}).identity(); b.Next != a.Next { // même après un redémarrage
		t.Error("ticket changé sans réponse du serveur")
	}
	c.synced(nil)
	b := c.identity()
	if b.Ticket != a.Next || b.Next == a.Next || b.Next == "" {
		t.Errorf("%+v", b)
	}
	c.synced(&apiError{proto.StatusClone, "copie"})
	if st := readMachine(c.dir); !st.Blocked || st.Next != b.Next || st.Ticket != b.Ticket {
		t.Errorf("%+v", st)
	}
	c.synced(nil)
	if st := readMachine(c.dir); st.Blocked || st.Ticket != b.Next {
		t.Errorf("%+v", st)
	}
	// Disque inutilisable : le ticket continue en mémoire.
	c.dir = filepath.Join(c.dir, "absent")
	x := c.identity()
	if c.synced(nil); c.identity().Ticket != x.Next {
		t.Error("ticket perdu")
	}
}

func TestEnrollBlocked(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "agent.json"), []byte("{}"), 0o600)
	enroll := func() string { return Enroll(dir, "https://127.0.0.1:1", "x", "x", "", false).Error() }
	if s := enroll(); s[:len("cet agent est déjà")] != "cet agent est déjà" {
		t.Error(s)
	}
	saveJSON(machinePath(dir), machineState{Blocked: true})
	if s := enroll(); s[:len("cet agent est déjà")] == "cet agent est déjà" {
		t.Error("une copie bloquée doit pouvoir être reliée à part :", s)
	}
}

// Une machine retirée se relie sans --force ; un accès encore valable, ou un serveur muet, ne sont jamais écrasés.
func TestEnrollRevoked(t *testing.T) {
	code := 200
	body := `{"error":"agent inconnu ou révoqué"}`
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/agent/v1/enroll":
			io.WriteString(w, `{"agentId":"neuf","secret":"s2"}`)
		case r.Header.Get("Authorization") != "Bearer ancien.s1":
			t.Error("accès non présenté")
		default:
			w.WriteHeader(code)
			io.WriteString(w, body)
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	old := Config{Server: srv.URL, AgentID: "ancien", Secret: "s1", CAPEM: pki.CertPEM(srv.Certificate()), IntervalSec: 90, AllowedPaths: []string{"/x"}}
	saveJSON(filepath.Join(dir, "agent.json"), old)
	enroll := func() (*Config, error) {
		err := Enroll(dir, srv.URL, "code", "web", pki.SHA256(srv.Certificate()), false)
		c, e := Load(dir)
		if e != nil {
			t.Fatal(e)
		}
		return c, err
	}
	for _, x := range []struct {
		code int
		body string
	}{{200, "{}"}, {403, `{"error":"accès suspendu"}`}, {409, `{"error":"copie"}`}, {500, ""}, {401, "<html>proxy</html>"}} {
		code, body = x.code, x.body
		if c, err := enroll(); err == nil || !strings.Contains(err.Error(), "rien n'a été changé") || c.AgentID != "ancien" {
			t.Errorf("%d : %v %s", x.code, err, c.AgentID)
		}
	}
	code, body = 401, `{"error":"agent inconnu ou révoqué"}`
	c, err := enroll()
	if err != nil || c.AgentID != "neuf" || c.IntervalSec != 90 || c.AllowedPaths[0] != "/x" {
		t.Errorf("%v %+v", err, c)
	}
}

func TestThisMachine(t *testing.T) {
	a, b := thisMachine(), thisMachine()
	if a.MachineID != b.MachineID || len(a.MACs) != len(b.MACs) || a.Host == "" {
		t.Errorf("%+v %+v", a, b)
	}
}
