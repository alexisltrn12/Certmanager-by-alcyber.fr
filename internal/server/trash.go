package server

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
)

// Trashed est un certificat supprimé, gardé avec ses clés jusqu'à ce que la corbeille soit vidée.
// Il n'est plus ni renouvelé, ni surveillé, ni remis aux agents.
type Trashed struct {
	Cert      *Certificate `json:"cert"`
	DeletedAt time.Time    `json:"deletedAt"`
}

type trashView struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Domains   []string   `json:"domains"`
	NotAfter  *time.Time `json:"notAfter"`
	DeletedAt time.Time  `json:"deletedAt"`
}

func (db *DB) trashView() []trashView {
	out := []trashView{}
	for id, t := range db.Trash {
		v := trashView{ID: id, Name: t.Cert.Name, Domains: t.Cert.Domains, DeletedAt: t.DeletedAt}
		if cur := t.Cert.Current(); cur != nil {
			v.NotAfter = &cur.NotAfter
		}
		out = append(out, v)
	}
	slices.SortFunc(out, func(a, b trashView) int { return b.DeletedAt.Compare(a.DeletedAt) })
	return out
}

func (db *DB) nameTaken(name string) bool {
	for _, c := range db.Certificates {
		if strings.EqualFold(c.Name, name) {
			return true
		}
	}
	return false
}

// certDelete met le certificat à la corbeille.
func (s *Server) certDelete(_ http.ResponseWriter, r *http.Request) (any, error) {
	id, name := r.PathValue("id"), ""
	err := s.store.Update(func(d *DB) error {
		c := d.Certificates[id]
		if c == nil {
			return errNotFound
		}
		for _, x := range d.Deployments {
			if x.CertID == id {
				return bad("ce certificat est encore déployé : retirez d'abord ses déploiements")
			}
		}
		if d.Web != nil && d.Web.CertID == id {
			return bad("ce certificat sert à l'adresse de l'interface : choisissez-en d'abord un autre dans « Réglages »")
		}
		name = c.Name
		delete(d.Certificates, id)
		d.Trash[id] = &Trashed{Cert: c, DeletedAt: time.Now().UTC()}
		return nil
	})
	if err == nil {
		s.eventBy(r, "warn", "Certificat %s mis à la corbeille", name)
	}
	return nil, err
}

func (s *Server) trashRestore(_ http.ResponseWriter, r *http.Request) (any, error) {
	id, old, name := r.PathValue("id"), "", ""
	err := s.store.Update(func(d *DB) error {
		t := d.Trash[id]
		if t == nil {
			return errNotFound
		}
		c := t.Cert
		old, name = c.Name, c.Name
		// Le nom a pu être repris entre-temps par un autre certificat.
		for n := 2; d.nameTaken(name); n++ {
			name = fmt.Sprintf("%s (%d)", old, n)
		}
		c.Name = name
		// Renouvellement et alertes repartent de zéro, sans attendre un ancien délai.
		c.Failures, c.NextTry, c.AlertedDays = 0, time.Time{}, 0
		delete(d.Trash, id)
		d.Certificates[id] = c
		return nil
	})
	if err != nil {
		return nil, err
	}
	if name != old {
		s.eventBy(r, "info", "Certificat %s restauré sous le nom %s", old, name)
	} else {
		s.eventBy(r, "info", "Certificat %s restauré", name)
	}
	return map[string]any{"name": name, "renamed": name != old}, nil
}

func (s *Server) trashDelete(_ http.ResponseWriter, r *http.Request) (any, error) {
	id, name := r.PathValue("id"), ""
	err := s.store.Update(func(d *DB) error {
		t := d.Trash[id]
		if t == nil {
			return errNotFound
		}
		name = t.Cert.Name
		delete(d.Trash, id)
		return nil
	})
	if err == nil {
		s.eventBy(r, "warn", "Certificat %s supprimé définitivement", name)
	}
	return nil, err
}

func (s *Server) trashEmpty(_ http.ResponseWriter, r *http.Request) (any, error) {
	var names []string
	err := s.store.Update(func(d *DB) error {
		for _, t := range d.Trash {
			names = append(names, t.Cert.Name)
		}
		clear(d.Trash)
		return nil
	})
	if err == nil && len(names) > 0 {
		slices.Sort(names)
		s.eventBy(r, "warn", "Corbeille des certificats vidée : %s", strings.Join(names, ", "))
	}
	return nil, err
}
