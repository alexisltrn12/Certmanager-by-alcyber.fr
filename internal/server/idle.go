package server

import (
	"net/http"
	"time"
)

// Déconnexion après une période sans activité. La page s'actualise seule toutes les dix secondes : ces demandes portent
// l'en-tête autoHeader et ne comptent pas, sinon une page oubliée resterait ouverte jusqu'à la fin de sessionTTL.

const (
	autoHeader  = "X-Certmanager-Auto"
	defaultIdle = 30 // minutes
	minIdle     = 5
	maxIdle     = int(sessionTTL / time.Minute)
)

// idleMinutes vaut 0 si seule la durée maximale d'une session compte.
func (db *DB) idleMinutes() int {
	if db.Idle == nil {
		return defaultIdle
	}
	return *db.Idle
}

// open dit si la session est encore valable. idle est le réglage du moment, qui vaut aussi pour les sessions déjà ouvertes.
func (x session) open(now time.Time, idle int) bool {
	return now.Before(x.exp) && (idle == 0 || now.Sub(x.seen) < time.Duration(idle)*time.Minute)
}

// touch note que la personne se sert de sa session.
func (s *Server) touch(r *http.Request) {
	c, err := r.Cookie(s.cookieName())
	if err != nil || r.Header.Get(autoHeader) != "" {
		return
	}
	k := hashToken(c.Value)
	s.auth.mu.Lock()
	defer s.auth.mu.Unlock()
	if x, ok := s.auth.sessions[k]; ok {
		x.seen = time.Now()
		s.auth.sessions[k] = x
	}
}

// activity ne fait rien d'autre que passer par allow : la page l'appelle quand la personne lit ou écrit sans rien
// demander au serveur, et, avec autoHeader, pour savoir si la session est encore ouverte.
func (s *Server) activity(http.ResponseWriter, *http.Request) (any, error) { return nil, nil }

func (s *Server) idleSave(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct{ Minutes int }
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	if in.Minutes != 0 && (in.Minutes < minIdle || in.Minutes > maxIdle) {
		return nil, bad("la durée sans activité doit être comprise entre %d et %d minutes", minIdle, maxIdle)
	}
	if err := s.store.Update(func(d *DB) error { d.Idle = &in.Minutes; return nil }); err != nil {
		return nil, err
	}
	if in.Minutes == 0 {
		s.eventBy(r, "warn", "Déconnexion en cas d'inactivité désactivée par %s", s.who(r))
	} else {
		s.eventBy(r, "warn", "Déconnexion après %d minutes sans activité, réglée par %s", in.Minutes, s.who(r))
	}
	return nil, nil
}
