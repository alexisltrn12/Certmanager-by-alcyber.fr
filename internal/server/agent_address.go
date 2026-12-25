package server

import (
	"net/http"
	"slices"
	"time"
)

// L'identifiant d'un agent est un fichier : copié sur une autre machine, il donnerait accès aux clés privées qu'il reçoit.
// Une connexion depuis une adresse jamais vue est donc signalée. Elle n'est pas bloquée : un simple changement
// d'adresse ne doit pas empêcher un renouvellement.

const maxAddresses = 10

// AgentAddress est une adresse d'où l'agent s'est connecté ; en IPv6, son réseau /64.
type AgentAddress struct {
	IP      string    `json:"ip"`
	Since   time.Time `json:"since"`
	Pending bool      `json:"pending,omitempty"` // nouvelle, pas encore confirmée par un administrateur
}

func (a *Agent) address() string {
	if n := len(a.Addresses); n > 0 {
		return a.Addresses[n-1].IP
	}
	return ""
}

// seenFrom note l'adresse, la dernière utilisée en fin de liste, et dit si elle est nouvelle.
func (a *Agent) seenFrom(ip string) bool {
	x := AgentAddress{IP: ip, Since: time.Now().UTC()}
	i := slices.IndexFunc(a.Addresses, func(o AgentAddress) bool { return o.IP == ip })
	// La toute première adresse sert de référence, y compris après une mise à jour de Certmanager.
	x.Pending = i < 0 && len(a.Addresses) > 0
	if i >= 0 {
		x = a.Addresses[i]
		a.Addresses = slices.Delete(a.Addresses, i, i+1)
	}
	a.Addresses = append(a.Addresses, x)
	if n := len(a.Addresses); n > maxAddresses {
		a.Addresses = a.Addresses[n-maxAddresses:]
	}
	return i < 0 && x.Pending
}

func (a *Agent) pendingAddresses() []AgentAddress {
	return slices.DeleteFunc(slices.Clone(a.Addresses), func(x AgentAddress) bool { return !x.Pending })
}

// noteAddress est appelée à chaque demande d'un agent reconnu, avant d'y répondre.
func (s *Server) noteAddress(a *Agent, r *http.Request) error {
	ip := limitKey(r)
	if a.address() == ip {
		return nil
	}
	isNew, old := false, ""
	if err := s.store.Update(func(d *DB) error {
		x := d.Agents[a.ID]
		if x == nil {
			return httpError{401, "agent révoqué"}
		}
		old = x.address()
		isNew = x.seenFrom(ip)
		return nil
	}); err != nil || !isNew {
		return err
	}
	s.eventBy(r, "warn", "Le serveur %s se connecte depuis une nouvelle adresse : %s au lieu de %s", a.Name, ip, old)
	s.queue(alert{aboutAddress, "Le serveur " + a.Name + " se connecte depuis une nouvelle adresse : " + ip + " au lieu de " + old + ".\n\n" +
		"Si vous avez changé l'adresse de cette machine, confirmez-la dans « Serveurs ». Sinon, son accès a peut-être été copié : " +
		"retirez ce serveur dans « Serveurs », puis remplacez ses certificats.", map[string]string{"serveur": a.Name, "adresse": ip, "ancienne_adresse": old}})
	return nil
}

// agentAddress confirme les adresses que l'administrateur a vues, et seulement celles-là.
func (s *Server) agentAddress(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct{ IPs []string }
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	name, done := "", []string{}
	err := s.store.Update(func(d *DB) error {
		a := d.Agents[r.PathValue("id")]
		if a == nil {
			return errNotFound
		}
		name = a.Name
		for i, x := range a.Addresses {
			if x.Pending && slices.Contains(in.IPs, x.IP) {
				a.Addresses[i].Pending = false
				done = append(done, x.IP)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, ip := range done {
		s.eventBy(r, "info", "Nouvelle adresse %s du serveur %s confirmée par %s", ip, name, s.who(r))
	}
	return nil, nil
}
