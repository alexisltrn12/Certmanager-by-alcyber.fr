package server

import (
	"net/http"
	"slices"
	"time"

	"certmanager/internal/proto"
)

// Une machine clonée emporte l'accès de son agent. Deux indices la trahissent :
//   - son identifiant système ou ses cartes réseau ne sont pas ceux de l'originale ;
//   - le ticket, remplacé à chaque passage : si deux machines partent du même, une seule peut suivre.
//
// La copie ne reçoit plus rien, et l'originale continue. Un instantané restauré présente lui aussi un vieux ticket,
// mais il est seul : il est admis de nouveau une fois l'ancien état resté silencieux assez longtemps.

const (
	syncPath      = "/agent/v1/sync"
	maxClones     = 10
	cloneForget   = 24 * time.Hour // une copie éteinte ou reliée à part n'est plus affichée
	restoreSilent = 10 * time.Minute
)

var errClone = httpError{proto.StatusClone, "cette machine est une copie d'un serveur déjà relié : elle ne reçoit aucun certificat. " +
	"Dans Certmanager, « Ajouter un serveur » donne la commande pour la relier à part"}

// Machine est la machine admise. Les tickets sont hachés, comme le secret.
type Machine struct {
	MachineID string    `json:"machineId"`
	MACs      []string  `json:"macs"`
	Ticket    string    `json:"ticket"`
	Previous  string    `json:"previous"` // pour une réponse perdue : l'agent renvoie alors la même demande
	Seen      time.Time `json:"seen"`
	Interval  int       `json:"interval"`
}

type Clone struct {
	Machine           // Ticket : celui qu'elle présente. Seen : dernier passage
	ID      string    `json:"id"`
	Host    string    `json:"host"`
	IP      string    `json:"ip"`
	Since   time.Time `json:"since"`
	Alerted bool      `json:"alerted"` // sinon, peut-être un instantané restauré
	Old     bool      `json:"old"`     // agent trop ancien pour s'identifier
}

type cloneView struct {
	ID      string    `json:"id"`
	Host    string    `json:"host"`
	IP      string    `json:"ip"`
	Since   time.Time `json:"since"`
	Seen    time.Time `json:"seen"`
	Waiting bool      `json:"waiting"`
}

func (a *Agent) cloneViews() []cloneView {
	out := []cloneView{}
	for _, c := range a.Clones {
		if time.Since(c.Seen) < cloneForget {
			out = append(out, cloneView{c.ID, c.Host, c.IP, c.Since, c.Seen, !c.Alerted})
		}
	}
	return out
}

func newMachine(in *proto.Identity) Machine {
	m := Machine{MachineID: clip(in.MachineID, 64), Ticket: hashToken(in.Ticket), Seen: time.Now().UTC(), Interval: min(max(in.IntervalSec, 0), 86400)}
	for _, x := range in.MACs[:min(len(in.MACs), 50)] {
		m.MACs = append(m.MACs, clip(x, 64))
	}
	return m
}

// sameHardware tolère une carte réseau ajoutée ou retirée, et ce que l'une des deux n'a pas pu lire.
func (m *Machine) sameHardware(x *Machine) bool {
	if m.MachineID != "" && x.MachineID != "" && m.MachineID != x.MachineID {
		return false
	}
	return len(m.MACs) == 0 || len(x.MACs) == 0 || slices.ContainsFunc(x.MACs, func(s string) bool { return slices.Contains(m.MACs, s) })
}

func (m *Machine) silent() bool {
	return time.Since(m.Seen) > max(restoreSilent, 3*time.Duration(m.Interval)*time.Second)
}

// accept fait de x la machine admise, avec next comme prochain ticket.
func (a *Agent) accept(x Machine, next string) {
	if a.Machine != nil && a.Machine.sameHardware(&x) { // un indice illisible cette fois-ci n'est pas oublié
		if x.MachineID == "" {
			x.MachineID = a.Machine.MachineID
		}
		if len(x.MACs) == 0 {
			x.MACs = a.Machine.MACs
		}
	}
	x.Previous, x.Ticket = x.Ticket, next
	a.Machine = &x
}

// holds contrôle les demandes faites entre deux passages.
func (a *Agent) holds(ticket string) bool {
	return a.Machine == nil || ticket != "" && hashToken(ticket) == a.Machine.Ticket
}

// checkMachine refuse un passage qui ne vient pas de la machine admise.
func (s *Server) checkMachine(a *Agent, in *proto.Identity, r *http.Request) error {
	ip := limitKey(r)
	var seen *Clone // à signaler
	blocked, restored := false, false
	if err := s.store.Update(func(d *DB) error {
		a := d.Agents[a.ID]
		if a == nil {
			return httpError{401, "agent révoqué"}
		}
		a.Clones = slices.DeleteFunc(a.Clones, func(c Clone) bool { return time.Since(c.Seen) >= cloneForget })
		if in == nil && a.Machine == nil {
			return nil
		}
		old := in == nil
		if old {
			in = &proto.Identity{}
		} else if in.Next == "" {
			return bad("passage sans ticket")
		}
		x, next, ref := newMachine(in), hashToken(in.Next), a.Machine
		if ref == nil {
			a.accept(x, next)
			return nil
		}
		// Une copie garde le même prochain ticket tant qu'elle est refusée.
		i := slices.IndexFunc(a.Clones, func(c Clone) bool { return c.ID == next })
		same := !old && ref.sameHardware(&x)
		if same && (x.Ticket == ref.Ticket || x.Ticket == ref.Previous && next == ref.Ticket) {
			a.accept(x, next)
			return nil
		}
		if same && ref.silent() && (i < 0 || !a.Clones[i].Alerted) {
			a.accept(x, next)
			if i >= 0 {
				a.Clones = slices.Delete(a.Clones, i, i+1)
			}
			restored = true
			return nil
		}
		blocked = true
		if i < 0 {
			if len(a.Clones) >= maxClones {
				return nil
			}
			a.Clones = append(a.Clones, Clone{ID: next, Since: x.Seen})
			i = len(a.Clones) - 1
		}
		c := &a.Clones[i]
		c.Machine, c.Host, c.IP, c.Old = x, clip(in.Host, 255), ip, old
		if !c.Alerted && (!same || ref.Seen.After(c.Since)) { // les deux sont en marche
			c.Alerted = true
			y := *c
			seen = &y
		}
		return nil
	}); err != nil {
		return err
	}
	if restored {
		s.eventBy(r, "info", "Le serveur %s revient d'un état antérieur (%s, %s) : il est de nouveau admis", a.Name, clip(in.Host, 255), ip)
	}
	if seen != nil {
		s.eventBy(r, "warn", "Copie bloquée : une autre machine (%s, %s) utilise l'accès du serveur %s", seen.host(), ip, a.Name)
		s.queue(alert{aboutClone, "Une autre machine (" + seen.host() + ", " + ip + ") utilise l'accès du serveur " + a.Name + ". Elle est bloquée et ne reçoit aucun certificat.\n\n" +
			"Si vous avez cloné ce serveur, reliez la copie à part : « Serveurs », puis « Ajouter un serveur ». Si c'est la même machine, " +
			"par exemple avec une nouvelle carte réseau, confirmez-la dans « Serveurs ». Si vous ne la connaissez pas, " +
			"retirez ce serveur, puis remplacez ses certificats.", map[string]string{"serveur": a.Name, "machine": seen.host(), "adresse": ip}})
	}
	if blocked {
		return errClone
	}
	return nil
}

func (c *Clone) host() string {
	if c.Host == "" {
		return "?"
	}
	return c.Host
}

// forgetClone retire des avertissements une copie qui vient d'être reliée à part.
func (d *DB) forgetClone(in *proto.Identity) {
	if in == nil || in.MachineID == "" || len(in.MACs) == 0 {
		return
	}
	x := newMachine(in)
	for _, a := range d.Agents {
		a.Clones = slices.DeleteFunc(a.Clones, func(c Clone) bool { return !c.Old && c.sameHardware(&x) })
	}
}

// agentMachine admet la machine choisie à la place de l'autre, qui sera bloquée à son tour si elle se connecte encore.
func (s *Server) agentMachine(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct{ Clone string }
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	name := ""
	var c Clone
	err := s.store.Update(func(d *DB) error {
		a := d.Agents[r.PathValue("id")]
		if a == nil {
			return errNotFound
		}
		i := slices.IndexFunc(a.Clones, func(c Clone) bool { return c.ID == in.Clone })
		if i < 0 {
			return errNotFound
		}
		name, c = a.Name, a.Clones[i]
		if c.Old {
			a.Machine = nil
		} else {
			m := c.Machine
			a.Machine = &m
		}
		a.Clones = slices.Delete(a.Clones, i, i+1)
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.eventBy(r, "warn", "Machine %s (%s) admise comme serveur %s par %s", c.host(), c.IP, name, s.who(r))
	return nil, nil
}
