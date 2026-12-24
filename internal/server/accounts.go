package server

import (
	"context"
	"errors"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"
)

// role donne les droits d'une session, du plus faible au plus fort.
type role int

const (
	roleNone     role = iota
	roleReader        // voit les certificats, les serveurs et le journal
	roleOperator      // demande, renouvelle et déploie, sans jamais recevoir de clé privée
	roleAdmin         // tout, dont l'export des clés privées et les réglages
)

var errRole = httpError{403, "votre compte n'a pas le droit de faire cette action"}

// String est le nom écrit dans le journal.
func (r role) String() string {
	return [...]string{"sans droit", "lecture seule", "opérateur", "administrateur"}[r]
}

// key est le nom utilisé par l'interface.
func (r role) key() string { return [...]string{"none", "reader", "operator", "admin"}[r] }

// Account garde la double authentification d'un compte de l'annuaire. Ses droits n'y sont pas :
// ils viennent toujours de ses groupes.
type Account struct {
	Name     string        `json:"name"`
	TOTP     *TOTPSettings `json:"totp"`
	LastSeen time.Time     `json:"lastSeen"`
	LastRole string        `json:"lastRole"` // pour information
}

// totp renvoie la double authentification d'un compte. Un identifiant vide désigne le compte local.
func (db *DB) totp(account string) *TOTPSettings {
	if account == "" {
		return db.TOTP
	}
	if a := db.Accounts[account]; a != nil {
		return a.TOTP
	}
	return nil
}

// seen note la dernière connexion d'un compte de l'annuaire.
func (s *Server) seen(x session) error {
	if x.local() {
		return nil
	}
	return s.store.Update(func(d *DB) error {
		a := d.Accounts[x.account]
		if a == nil { // réinitialisé pendant la connexion
			return errTOTPCode
		}
		a.Name, a.LastRole, a.LastSeen = x.login, x.role.key(), time.Now().UTC()
		return nil
	})
}

type accountView struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Role     string    `json:"role"`
	LastSeen time.Time `json:"lastSeen"`
	Recovery int       `json:"recovery"`
}

func accountsView(db *DB) []accountView {
	out := []accountView{}
	for id, a := range db.Accounts {
		if a.TOTP != nil {
			out = append(out, accountView{id, a.Name, a.LastRole, a.LastSeen, len(a.TOTP.Recovery)})
		}
	}
	slices.SortFunc(out, func(a, b accountView) int {
		return strings.Compare(strings.ToLower(a.Name)+a.ID, strings.ToLower(b.Name)+b.ID)
	})
	return out
}

// accountReset oublie la double authentification d'un compte de l'annuaire, par exemple après la perte
// d'un téléphone. Il devra en activer une nouvelle à sa prochaine connexion.
func (s *Server) accountReset(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct{ Confirm string }
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	id, name := r.PathValue("id"), ""
	if s.store.View().Accounts[id] == nil {
		return nil, errNotFound
	}
	// Ensuite, le mot de passe seul suffit pour activer un autre téléphone : une session laissée ouverte ne suffit pas.
	if err := s.confirm(r, in.Confirm); err != nil {
		return nil, err
	}
	who := s.who(r)
	if err := s.store.Update(func(d *DB) error {
		a := d.Accounts[id]
		if a == nil {
			return errNotFound
		}
		name = a.Name
		delete(d.Accounts, id)
		return nil
	}); err != nil {
		return nil, err
	}
	s.dropSessions(func(x session) bool { return x.account == id })
	s.event("warn", "Double authentification de %s réinitialisée par %s", name, who)
	return nil, nil
}

// setRole applique aux sessions ouvertes un changement de groupe fait dans l'annuaire.
func (s *Server) setRole(u ldapUser) {
	changed := false
	s.auth.mu.Lock()
	for k, x := range s.auth.sessions {
		if x.account == u.id && x.role != u.role {
			x.role, changed = u.role, true
			s.auth.sessions[k] = x
		}
	}
	s.auth.mu.Unlock()
	if changed {
		s.event("warn", "Droits de %s changés dans l'annuaire : %s", u.name, u.role)
	}
}

const recheckEvery = 5 * time.Minute

func (s *Server) watchAccounts(ctx context.Context) {
	t := time.NewTicker(recheckEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.recheckAccounts()
		}
	}
}

// recheckAccounts relit dans l'annuaire les groupes des comptes connectés ou ayant une clé API. Un compte retiré ou désactivé
// est déconnecté. Si l'annuaire est en panne, rien ne change : les sessions gardent leur durée limitée.
func (s *Server) recheckAccounts() {
	logins, open := map[string]string{}, map[string]bool{}
	for _, k := range s.store.View().APIKeys {
		if k.Account != "" {
			logins[k.Account] = k.Login
		}
	}
	s.auth.mu.Lock()
	for _, x := range s.auth.sessions {
		if !x.local() && time.Now().Before(x.exp) {
			logins[x.account], open[x.account] = x.login, true
		}
	}
	s.auth.mu.Unlock()
	l := s.store.View().LDAP
	if len(logins) == 0 || l == nil {
		return
	}
	pass, err := s.ldapPass(l)
	if err != nil {
		log.Printf("annuaire : %v", err)
		return
	}
	c, err := l.connect(pass)
	if err != nil {
		log.Printf("annuaire : droits non relus : %v", err)
		return
	}
	defer c.Close()
	for id, login := range logins {
		u, err := l.lookup(c, login)
		switch {
		case errors.Is(err, errRefused) || err == nil && u.id != id:
			s.dropSessions(func(x session) bool { return x.account == id })
			if open[id] {
				s.event("warn", "%s n'a plus accès dans l'annuaire : session fermée", login)
			}
			s.dropOwnerKeys(id, login)
		case err != nil:
			log.Printf("annuaire : droits non relus : %v", err)
			return
		default:
			s.setRole(u)
			if u.role < roleAdmin { // seul un administrateur peut avoir des clés API
				s.dropOwnerKeys(id, login)
			} else {
				s.auth.sawOwner(id)
			}
		}
	}
}
