package server

import (
	"fmt"
	"log"
	"maps"
	"net"
	"slices"
	"strings"
	"time"

	"certmanager/internal/pki"
	"certmanager/internal/proto"
)

const (
	foundFresh   = 48 * time.Hour         // au-delà, le certificat a pu être remplacé sans que l'analyse le sache
	foundForget  = 30 * 24 * time.Hour    // après l'expiration d'un certificat disparu, son suivi est effacé
	maxFoundText = 50                     // certificats détaillés par e-mail
	maxFoundAt   = 5                      // emplacements par certificat
	netSource    = "Analyse du réseau : " // machine sans agent
)

// foundAlert retient ce qui a déjà été signalé pour un certificat non géré, par empreinte.
type foundAlert struct {
	Days     int       `json:"days"` // dernier seuil signalé, -1 s'il a expiré
	NotAfter time.Time `json:"notAfter"`
}

type dueCert struct {
	foundCert
	left   time.Duration
	seen   []string // « machine : emplacement »
	served bool     // présenté par un port ouvert, et pas seulement un fichier oublié
}

// reached donne le plus petit seuil franchi : 0 si aucun, -1 si le certificat a expiré.
// most limite l'avance de tous les seuils.
func reached(left, most time.Duration, days []int) int {
	if left <= 0 {
		return -1
	}
	hit := 0
	for _, d := range days {
		if d > 0 && left <= min(time.Duration(d)*24*time.Hour, most) && (hit == 0 || d < hit) {
			hit = d
		}
	}
	return hit
}

// windowsRDP reconnaît le certificat que Windows crée, et recrée seul, pour le Bureau à distance.
func windowsRDP(f foundCert) bool {
	return f.SelfSigned && slices.ContainsFunc(f.Places, func(p proto.Place) bool {
		if p.Kind == "store" {
			return p.Where == "Remote Desktop"
		}
		_, port, _ := net.SplitHostPort(p.Where)
		return p.Kind == "port" && (port == "3389" || p.Where == "port 3389")
	})
}

// replaced dit si la même machine a un certificat plus récent pour les mêmes noms.
func replaced(f foundCert, all []foundCert) bool {
	return len(f.Domains) > 0 && slices.ContainsFunc(all, func(o foundCert) bool {
		return o.NotAfter.After(f.NotAfter) && !slices.ContainsFunc(f.Domains, func(n string) bool { return !slices.Contains(o.Domains, n) })
	})
}

// foundOn réunit les certificats non gérés de toutes les analyses récentes, chacun une seule fois.
func (s *Server) foundOn(db *DB, now time.Time) map[string]*dueCert {
	known := map[string]bool{}
	for _, c := range db.Certificates {
		for _, v := range c.Versions {
			known[v.Fingerprint] = true
		}
	}
	if s.tls.internal() {
		if c, err := s.tls.get(nil); err == nil {
			known[pki.SHA256(c.Leaf)] = true
		}
	}
	out := map[string]*dueCert{}
	add := func(from string, r *discoveryReport) {
		if r == nil || now.Sub(r.At) > foundFresh {
			return
		}
		for _, f := range r.Certs {
			served := slices.ContainsFunc(f.Places, func(p proto.Place) bool { return p.Kind == "port" })
			if known[f.Fingerprint] || windowsRDP(f) || !served && replaced(f, r.Certs) {
				continue
			}
			x := out[f.Fingerprint]
			if x == nil {
				x = &dueCert{foundCert: f, left: f.NotAfter.Sub(now)}
				out[f.Fingerprint] = x
			}
			x.served = x.served || served
			for _, p := range f.Places {
				at := from + p.Where
				if p.Detail != "" {
					at += " (" + p.Detail + ")"
				}
				x.seen = append(x.seen, at)
			}
		}
	}
	s.disco.mu.Lock()
	defer s.disco.mu.Unlock()
	for _, id := range slices.Sorted(maps.Keys(s.disco.data.Agents)) {
		if a := db.Agents[id]; a != nil {
			add(a.Name+" : ", s.disco.data.Agents[id])
		}
	}
	add(netSource, s.disco.data.Network)
	return out
}

// checkFound prévient, en un seul message, des certificats non gérés qui arrivent à expiration.
func (s *Server) checkFound(db *DB, now time.Time) {
	if !s.alertsConfigured() || db.Mail != nil && db.Mail.FoundOff {
		return
	}
	found := s.foundOn(db, now)
	s.disco.mu.Lock()
	next := maps.Clone(s.disco.data.Alerted)
	s.disco.mu.Unlock()
	if next == nil {
		next = map[string]foundAlert{}
	}
	changed := false
	var due []*dueCert
	for id, f := range found {
		// Certbot et les autres renouvellent au dernier tiers de la validité : prévenir seulement ensuite.
		hit, old := reached(f.left, f.NotAfter.Sub(f.NotBefore)/4, s.alertDays()), next[id].Days
		if hit == 0 || hit == old || hit < 0 && old == 0 && !f.served {
			continue
		}
		next[id], changed = foundAlert{hit, f.NotAfter}, true
		due = append(due, f)
	}
	for id, a := range next {
		if found[id] == nil && now.Sub(a.NotAfter) > foundForget {
			delete(next, id)
			changed = true
		}
	}
	if !changed {
		return
	}
	// Noté avant l'envoi : une base en panne ne doit pas faire partir le même e-mail en boucle.
	if err := s.disco.update(func(d *discoveryData) { d.Alerted = next }); err != nil {
		log.Printf("suivi des certificats non gérés non enregistré : %v", err)
		return
	}
	if len(due) == 0 {
		return
	}
	slices.SortFunc(due, func(a, b *dueCert) int {
		if c := a.NotAfter.Compare(b.NotAfter); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})
	var names []string
	for _, f := range due {
		names = append(names, f.Name)
	}
	s.event("warn", "Certificats non gérés expirés ou bientôt expirés : %s", clip(strings.Join(names, ", "), 500))
	s.queue(alert{foundText(due), mailFound})
}

func foundText(due []*dueCert) string {
	var b strings.Builder
	b.WriteString("SSL Discovery a trouvé des certificats qui arrivent à expiration. Certmanager ne les gère pas : il ne les renouvellera pas.\n")
	for i, f := range due {
		if i == maxFoundText {
			fmt.Fprintf(&b, "\nEt %d autres, à voir dans l'onglet SSL Discovery.\n", len(due)-i)
			break
		}
		day, n := f.NotAfter.Local().Format("02/01/2006"), int(f.left.Hours()/24)
		switch {
		case f.left <= 0:
			fmt.Fprintf(&b, "\n%s : a expiré le %s\n", f.Name, day)
		case n < 1:
			fmt.Fprintf(&b, "\n%s : expire le %s (moins d'un jour)\n", f.Name, day)
		case n == 1:
			fmt.Fprintf(&b, "\n%s : expire le %s (1 jour restant)\n", f.Name, day)
		default:
			fmt.Fprintf(&b, "\n%s : expire le %s (%d jours restants)\n", f.Name, day, n)
		}
		if f.SelfSigned {
			b.WriteString("  Autosigné\n")
		} else {
			fmt.Fprintf(&b, "  Émis par %s\n", f.IssuerCN)
		}
		for j, at := range f.seen {
			if j == maxFoundAt {
				fmt.Fprintf(&b, "  Et %d autres emplacements\n", len(f.seen)-j)
				break
			}
			fmt.Fprintf(&b, "  %s\n", at)
		}
	}
	return strings.TrimRight(b.String(), "\n")
}
