package agent

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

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

func TestThisMachine(t *testing.T) {
	a, b := thisMachine(), thisMachine()
	if a.MachineID != b.MachineID || len(a.MACs) != len(b.MACs) || a.Host == "" {
		t.Errorf("%+v %+v", a, b)
	}
}
