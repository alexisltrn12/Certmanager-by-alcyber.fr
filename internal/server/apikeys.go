package server

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"
)

// APIKey ouvre l'accès MCP à une IA, ou l'API en lecture à une application. Seule l'empreinte de la clé est gardée.
type APIKey struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Hash      string    `json:"hash"`
	Role      string    `json:"role"`    // IA : reader | operator | admin ; application : status | read
	Account   string    `json:"account"` // compte de l'annuaire qui l'a créée, vide pour le compte local
	Login     string    `json:"login"`
	CreatedAt time.Time `json:"createdAt"`
	ExpiresAt time.Time `json:"expiresAt"` // zéro : sans expiration
	LastUsed  time.Time `json:"lastUsed"`
	LastIP    string    `json:"lastIp"`
}

func (k APIKey) expired(now time.Time) bool { return !k.ExpiresAt.IsZero() && !now.Before(k.ExpiresAt) }

const (
	keyPrefix     = "cmk_"
	maxKeys       = 50
	maxKeyDays    = 365
	keyUsedEvery  = 5 * time.Minute // écriture de la dernière utilisation, au plus
	maxSources    = 1000            // adresses retenues par newSource
	maxKeyActions = 20              // par heure et par clé : une IA qui boucle ne doit pas épuiser les quotas des autorités
)

// keyRoles sont les droits d'une clé d'IA. Une clé d'application n'y est pas : elle n'ouvre que l'API en lecture.
var keyRoles = map[string]role{"reader": roleReader, "operator": roleOperator, "admin": roleAdmin}

// appKeys sont les droits d'une clé d'application, sous le nom écrit dans le journal.
var appKeys = map[string]string{"status": "état seulement", "read": "lecture par une application"}

// Une clé d'état ne donne que des nombres : elle peut durer aussi longtemps que l'outil de supervision.
const maxStatusDays = 5 * 365

var errKey = httpError{401, "clé API absente, inconnue ou expirée"}

type keyView struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Role      string    `json:"role"`
	Login     string    `json:"login"` // vide pour l'administrateur local
	CreatedAt time.Time `json:"createdAt"`
	ExpiresAt time.Time `json:"expiresAt"`
	LastUsed  time.Time `json:"lastUsed"`
	LastIP    string    `json:"lastIp"`
}

func keysView(db *DB) []keyView {
	out := []keyView{}
	for _, k := range db.APIKeys {
		out = append(out, keyView{k.ID, k.Name, k.Role, k.Login, k.CreatedAt, k.ExpiresAt, k.LastUsed, k.LastIP})
	}
	return out
}

func (s *Server) keyCreate(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Name, Role, Confirm string
		Days                int
		Forever             bool // demandé explicitement : une durée oubliée ne doit pas créer une clé sans fin
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 100 || strings.ContainsFunc(in.Name, unicode.IsControl) {
		return nil, bad("donnez un nom à la clé API")
	}
	rights, limit := appKeys[in.Role], maxKeyDays
	if r := keyRoles[in.Role]; r != roleNone {
		rights = r.String()
	}
	if rights == "" {
		return nil, bad("choisissez les droits de la clé API")
	}
	if in.Role == "status" {
		limit = maxStatusDays
	}
	if in.Forever {
		if in.Days != 0 {
			return nil, bad("choisissez une durée, ou une clé API sans expiration")
		}
	} else if in.Days < 1 || in.Days > limit {
		return nil, bad("la durée de la clé API doit être comprise entre 1 et %d jours", limit)
	}
	// La clé reste valable après la session : une session laissée ouverte ne suffit pas pour en créer une.
	if err := s.confirm(r, in.Confirm); err != nil {
		return nil, err
	}
	x, _ := s.session(r)
	secret, now := keyPrefix+newSecret(), time.Now().UTC()
	k := APIKey{ID: newID(), Name: in.Name, Hash: hashToken(secret), Role: in.Role, Account: x.account, Login: x.login,
		CreatedAt: now}
	if !in.Forever {
		k.ExpiresAt = now.AddDate(0, 0, in.Days)
	}
	if k.Role == "status" {
		k.Account = "" // la supervision ne s'arrête pas avec l'annuaire, ni au départ de celui qui l'a réglée
	}
	if err := s.store.Update(func(d *DB) error {
		if len(d.APIKeys) >= maxKeys {
			return bad("trop de clés API : supprimez celles qui ne servent plus")
		}
		for _, o := range d.APIKeys {
			if strings.EqualFold(o.Name, k.Name) {
				return bad("une clé API porte déjà le nom %q", k.Name)
			}
		}
		d.APIKeys = append(d.APIKeys, k)
		return nil
	}); err != nil {
		return nil, err
	}
	s.auth.sawOwner(k.Account)
	if in.Forever {
		s.eventBy(r, "warn", "Clé API %q créée par %s, droits : %s, sans expiration", k.Name, s.who(r), rights)
	} else {
		s.eventBy(r, "warn", "Clé API %q créée par %s, droits : %s, valable jusqu'au %s", k.Name, s.who(r), rights, k.ExpiresAt.Format("02/01/2006"))
	}
	return map[string]string{"key": secret}, nil
}

func (s *Server) keyDelete(_ http.ResponseWriter, r *http.Request) (any, error) {
	id, who := r.PathValue("id"), s.who(r)
	names, err := s.dropKeys(func(k APIKey) bool { return k.ID == id })
	if err != nil {
		return nil, err
	}
	if len(names) == 0 {
		return nil, errNotFound
	}
	s.event("warn", "Clé API %q supprimée par %s", names[0], who)
	return nil, nil
}

func (s *Server) dropKeys(match func(APIKey) bool) ([]string, error) {
	if !slices.ContainsFunc(s.store.View().APIKeys, match) {
		return nil, nil
	}
	var names []string
	err := s.store.Update(func(d *DB) error {
		d.APIKeys = slices.DeleteFunc(d.APIKeys, func(k APIKey) bool {
			if match(k) {
				names = append(names, k.Name)
				return true
			}
			return false
		})
		return nil
	})
	return names, err
}

// dropOwnerKeys supprime les clés d'un compte de l'annuaire qui n'est plus administrateur.
func (s *Server) dropOwnerKeys(account, login string) {
	names, err := s.dropKeys(func(k APIKey) bool { return k.Account != "" && k.Account == account })
	if err != nil {
		s.event("error", "Clés API de %s non supprimées : %v", login, err)
	}
	for _, n := range names {
		s.event("warn", "Clé API %q supprimée : %s n'est plus administrateur dans l'annuaire", n, login)
	}
}

// sawOwner note que l'annuaire vient de confirmer le compte.
func (a *auth) sawOwner(account string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.owners[account] = time.Now()
}

// ownerOK : comme une session, une clé ne survit pas plus de 8 heures à un annuaire qui ne répond plus.
func (a *auth) ownerOK(account string) bool {
	if account == "" {
		return true
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	last := a.owners[account]
	if last.Before(a.started) {
		last = a.started
	}
	return time.Since(last) < sessionTTL
}

// actionAllowed limite les actions d'une clé sur une heure glissante.
func (a *auth) actionAllowed(id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	ts := slices.DeleteFunc(a.actions[id], func(t time.Time) bool { return now.Sub(t) > time.Hour })
	ok := len(ts) < maxKeyActions
	if ok {
		ts = append(ts, now)
	}
	a.actions[id] = ts
	return ok
}

// keyAction note l'action dans le journal avant de la laisser faire, même si elle échoue ensuite.
func (s *Server) keyAction(x session, ip, what string) error {
	if !s.auth.actionAllowed(x.keyID) {
		return httpError{429, "trop d'actions avec cette clé API : 20 par heure au plus"}
	}
	s.event("info", "Clé API %q, depuis %s : %s", x.keyName, ip, what)
	return nil
}

type sessionKey struct{}

// useKey vérifie la clé API de la demande et note son utilisation. allowed choisit les droits acceptés.
func (s *Server) useKey(r *http.Request, allowed func(role string) bool) (APIKey, error) {
	scheme, tok, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if tok = strings.TrimSpace(tok); !strings.EqualFold(scheme, "Bearer") || !strings.HasPrefix(tok, keyPrefix) {
		return APIKey{}, errKey
	}
	hash, now := hashToken(tok), time.Now()
	db := s.store.View()
	// La clé est aléatoire (256 bits) : comparer les empreintes suffit.
	i := slices.IndexFunc(db.APIKeys, func(k APIKey) bool { return k.Hash == hash })
	if i < 0 || db.MustChange {
		return APIKey{}, errKey
	}
	k := db.APIKeys[i]
	if k.expired(now) || !s.auth.ownerOK(k.Account) {
		return APIKey{}, errKey
	}
	if !allowed(k.Role) {
		return APIKey{}, httpError{403, "cette clé API n'a pas le droit de lire cette adresse"}
	}
	ip := clientIP(r)
	fresh := ip != k.LastIP && s.auth.newSource(k.ID, ip)
	if fresh || now.Sub(k.LastUsed) > keyUsedEvery {
		if err := s.store.Update(func(d *DB) error {
			for i := range d.APIKeys {
				if d.APIKeys[i].ID == k.ID {
					d.APIKeys[i].LastUsed, d.APIKeys[i].LastIP = now.UTC(), ip
				}
			}
			return nil
		}); err != nil {
			s.auth.forgetSource(k.ID, ip)
			return APIKey{}, httpError{503, err.Error()}
		}
		if fresh {
			s.event("info", "Clé API %q utilisée depuis %s", k.Name, ip)
		}
	}
	return k, nil
}

type keySource struct{ id, ip string }

// newSource dit si la clé sert pour la première fois depuis cette adresse, depuis le démarrage :
// deux machines qui interrogent en alternance ne doivent pas remplir le journal.
func (a *auth) newSource(id, ip string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.sources) >= maxSources {
		clear(a.sources)
	}
	seen := a.sources[keySource{id, ip}]
	a.sources[keySource{id, ip}] = true
	return !seen
}

func (a *auth) forgetSource(id, ip string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.sources, keySource{id, ip})
}

// withKey vérifie la clé d'une IA et attache à la demande une session portant ses droits.
func (s *Server) withKey(r *http.Request) (*http.Request, error) {
	k, err := s.useKey(r, func(role string) bool { return keyRoles[role] != roleNone })
	if err != nil {
		return nil, err
	}
	x := session{exp: k.ExpiresAt, account: k.Account, login: k.Login, role: keyRoles[k.Role], keyID: k.ID, keyName: k.Name}
	return r.WithContext(context.WithValue(r.Context(), sessionKey{}, x)), nil
}
