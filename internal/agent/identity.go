package agent

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"certmanager/internal/proto"
)

// machineState est gardé dans machine.json. Le ticket change à chaque passage : deux machines qui partagent le même
// accès ne peuvent donc pas le suivre toutes les deux, même si elles se ressemblent en tout point.
type machineState struct {
	Ticket  string `json:"ticket"`            // accepté au dernier passage
	Next    string `json:"next,omitempty"`    // annoncé, pas encore confirmé par le serveur
	Blocked bool   `json:"blocked,omitempty"` // le serveur a reconnu une copie
}

func machinePath(dir string) string { return filepath.Join(dir, "machine.json") }

func readMachine(dir string) machineState {
	var st machineState
	if b, err := os.ReadFile(machinePath(dir)); err == nil && json.Unmarshal(b, &st) != nil {
		return machineState{}
	}
	return st
}

// machine relit le fichier à chaque fois : « certagent run --once » peut l'avoir changé.
func (c *Config) machine() machineState {
	if c.unsaved != nil {
		return *c.unsaved
	}
	return readMachine(c.dir)
}

// setMachine garde l'état en mémoire si le disque est plein : les renouvellements continuent.
func (c *Config) setMachine(st machineState) {
	c.unsaved = nil
	if err := saveJSON(machinePath(c.dir), st); err != nil {
		log.Printf("machine.json : %v", err)
		c.unsaved = &st
	}
}

// identity prépare le prochain ticket. Il est enregistré avant l'envoi : si la réponse se perd, le même est renvoyé.
func (c *Config) identity() *proto.Identity {
	st := c.machine()
	if st.Next == "" {
		b := make([]byte, 24)
		rand.Read(b)
		st.Next = base64.RawURLEncoding.EncodeToString(b)
		c.setMachine(st)
	}
	id := thisMachine()
	id.Ticket, id.Next, id.IntervalSec = st.Ticket, st.Next, c.IntervalSec
	return id
}

// synced tient compte de la réponse du serveur au passage.
func (c *Config) synced(err error) {
	st := c.machine()
	var e *apiError
	switch {
	case err == nil:
		c.setMachine(machineState{Ticket: st.Next})
	case errors.As(err, &e) && e.code == proto.StatusClone && !st.Blocked:
		st.Blocked = true
		c.setMachine(st)
	}
}

// thisMachine décrit la machine. Les identifiants sont hachés : le serveur n'a besoin que de les comparer.
func thisMachine() *proto.Identity {
	id := &proto.Identity{MachineID: mark("id", machineID())}
	id.Host, _ = os.Hostname()
	for _, m := range hardwareAddrs() {
		id.MACs = append(id.MACs, mark("mac", m))
	}
	slices.Sort(id.MACs)
	id.MACs = slices.Compact(id.MACs)
	return id
}

func mark(kind, v string) string {
	if v = strings.ToLower(strings.TrimSpace(v)); v == "" {
		return ""
	}
	h := sha256.Sum256([]byte("certagent " + kind + " " + v))
	return hex.EncodeToString(h[:16])
}

func interfaces() []net.Interface {
	all, err := net.Interfaces()
	if err != nil {
		return nil
	}
	return slices.DeleteFunc(all, func(i net.Interface) bool { return i.Flags&net.FlagLoopback != 0 || len(i.HardwareAddr) != 6 })
}
