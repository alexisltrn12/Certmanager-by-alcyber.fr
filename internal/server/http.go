package server

import (
	"cmp"
	"crypto/x509"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"certmanager/internal/pki"
	"certmanager/internal/proto"
)

//go:embed web
var webFS embed.FS

type httpError struct {
	code int
	msg  string
}

func (e httpError) Error() string { return e.msg }

func bad(format string, a ...any) error { return httpError{400, fmt.Sprintf(format, a...)} }

type handler func(w http.ResponseWriter, r *http.Request) (any, error)

func reply(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
		out, err := h(w, r)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		if err != nil {
			code := 400
			var he httpError
			if errors.As(err, &he) {
				code = he.code
			} else if errors.Is(err, errNotFound) {
				code = 404
			}
			w.WriteHeader(code)
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		if out == nil {
			out = map[string]bool{"ok": true}
		}
		json.NewEncoder(w).Encode(out)
	}
}

func readJSON(r *http.Request, v any) error {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		return bad("requête illisible : %v", err)
	}
	return nil
}

var errTrial = httpError{403, "ce serveur est un essai de restauration : on peut seulement le consulter"}

// action est une adresse de l'interface, avec le rôle minimal pour l'utiliser.
type action struct {
	pattern string
	min     role
	h       handler
}

// api est la seule liste des droits : l'interface masque des boutons, mais c'est ici que tout est contrôlé.
func (s *Server) api() []action {
	return []action{
		// Les seules actions permises avant d'avoir changé le mot de passe de départ, ou activé la double
		// authentification exigée. Chacune vérifie elle-même ce qu'elle donne.
		{"POST /api/logout", roleNone, s.logout},
		{"POST /api/password", roleNone, s.changePassword},
		{"GET /api/state", roleNone, s.state},
		{"POST /api/totp/setup", roleNone, s.totpSetup},
		{"POST /api/totp/enable", roleNone, s.totpEnable},
		{"POST /api/activity", roleNone, s.activity},

		// Chacun gère la double authentification de son propre compte.
		{"POST /api/totp/recovery", roleReader, s.totpRecovery},
		{"POST /api/totp/disable", roleReader, s.totpDisable},

		{"POST /api/certs/import", roleOperator, s.certImport},
		{"POST /api/certs/issue", roleOperator, s.certIssue},
		{"POST /api/certs/csr", roleOperator, s.certCSR},
		{"POST /api/certs/{id}/complete", roleOperator, s.certComplete},
		{"POST /api/certs/{id}/renew", roleOperator, s.certRenew},
		{"POST /api/certs/{id}/settings", roleOperator, s.certSettings},
		{"POST /api/deployments", roleOperator, s.deployCreate},
		{"POST /api/deployments/{id}/redeploy", roleOperator, s.deployAgain},
		{"DELETE /api/deployments/{id}", roleOperator, s.deployDelete},
		{"POST /api/discovery/run", roleOperator, s.discoveryRun},

		{"POST /api/certs/{id}/export", roleAdmin, s.certExport},
		{"DELETE /api/certs/{id}", roleAdmin, s.certDelete},
		{"POST /api/certs/{id}/revoke", roleAdmin, s.certRevoke},
		{"POST /api/web", roleAdmin, s.webSave},
		{"DELETE /api/web", roleAdmin, s.webDelete},
		{"POST /api/idle", roleAdmin, s.idleSave},
		{"POST /api/outside", roleAdmin, s.outsideSave},
		{"DELETE /api/outside", roleAdmin, s.outsideDelete},
		{"POST /api/trash/{id}/restore", roleAdmin, s.trashRestore},
		{"DELETE /api/trash/{id}", roleAdmin, s.trashDelete},
		{"DELETE /api/trash", roleAdmin, s.trashEmpty},
		{"POST /api/sources", roleAdmin, s.sourceAdd},
		{"POST /api/sources/authority", roleAdmin, s.authorityAdd},
		{"POST /api/sources/authority/days", roleAdmin, s.authorityChange},
		{"POST /api/sources/keys", roleAdmin, s.sourceKeys},
		{"POST /api/sources/rename", roleAdmin, s.sourceRename},
		{"POST /api/sources/delete", roleAdmin, s.sourceDelete},
		// Gérer un site change la configuration de Nginx ou d'Apache.
		{"POST /api/sites/manage", roleAdmin, s.siteManage},
		{"POST /api/deployments/{id}/undo", roleAdmin, s.siteUndo},
		// Relier une machine revient à pouvoir y recevoir des clés privées.
		{"POST /api/tokens", roleAdmin, s.tokenCreate},
		{"DELETE /api/agents/{id}", roleAdmin, s.agentDelete},
		{"POST /api/agents/update", roleAdmin, s.agentUpdate},
		{"POST /api/agents/{id}/address", roleAdmin, s.agentAddress},
		{"POST /api/agents/{id}/machine", roleAdmin, s.agentMachine},
		{"POST /api/server-update", roleAdmin, s.serverUpdate},
		{"POST /api/server-ca/replace", roleAdmin, s.serverCAReplace},
		{"POST /api/server-ca/relink", roleAdmin, s.relinkCreate},
		{"POST /api/pfx-password", roleAdmin, s.pfxPasswordSave},
		{"DELETE /api/pfx-password", roleAdmin, s.pfxPasswordDelete},
		{"POST /api/alerts/test", roleAdmin, s.alertTest},
		{"POST /api/mail", roleAdmin, s.mailSave},
		{"DELETE /api/mail", roleAdmin, s.mailDelete},
		{"POST /api/mail/texts", roleAdmin, s.mailTextsSave},
		{"POST /api/notify", roleAdmin, s.notifySave},
		{"POST /api/siem", roleAdmin, s.siemSave},
		{"DELETE /api/siem", roleAdmin, s.siemDelete},
		{"POST /api/backup/prepare", roleAdmin, s.backupPrepare},
		{"POST /api/backup/host", roleAdmin, s.backupHost},
		{"POST /api/backup", roleAdmin, s.backupSave},
		{"DELETE /api/backup", roleAdmin, s.backupDelete},
		{"POST /api/backup/run", roleAdmin, s.backupNow},
		{"POST /api/backup/check", roleAdmin, s.backupCheck},
		{"DELETE /api/backup/reminder", roleAdmin, s.backupReminderHide},
		{"POST /api/ldap", roleAdmin, s.ldapSave},
		{"DELETE /api/ldap", roleAdmin, s.ldapDelete},
		{"DELETE /api/accounts/{id}", roleAdmin, s.accountReset},
		{"POST /api/discovery/network", roleAdmin, s.discoveryNetwork},
		{"POST /api/keys", roleAdmin, s.keyCreate},
		{"DELETE /api/keys/{id}", roleAdmin, s.keyDelete},
	}
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	sub, _ := fs.Sub(webFS, "web")
	static := http.FileServerFS(sub)
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		// Après une mise à jour, le navigateur ne doit pas mélanger d'anciens et de nouveaux fichiers.
		w.Header().Set("Cache-Control", "no-cache")
		static.ServeHTTP(w, r)
	})
	mux.HandleFunc("POST /api/login", reply(s.csrf(s.login)))
	mux.HandleFunc("GET /api/login", reply(s.loginOptions))

	for _, a := range s.api() {
		if s.cfg.Trial && !trialAllowed(a) {
			a.h = func(http.ResponseWriter, *http.Request) (any, error) { return nil, errTrial }
		}
		mux.HandleFunc(a.pattern, reply(s.csrf(s.allow(a.min, a.h))))
	}

	if !s.cfg.Trial { // ni agents, ni IA, ni applications : ils parlent au vrai serveur
		s.readRoutes(mux)
		for _, m := range []string{"POST", "GET", "DELETE"} { // les deux derniers sont refusés par le protocole, avec le bon code
			mux.Handle(m+" "+mcpPath, s.mcpHandler())
		}

		mux.HandleFunc("GET /agent/v1/download/{platform}", s.agentDownload)
		mux.HandleFunc("POST /agent/v1/enroll", reply(s.agentEnroll))
		mux.HandleFunc("POST /agent/v1/relink", reply(s.agentRelink))
		s.agentRoutes(mux)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.RemoteAddr = net.JoinHostPort(realIP(r, s.cfg.proxies), "0")
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		mux.ServeHTTP(w, r)
	})
}

// agentRoutes sont les adresses réservées aux agents déjà reliés, sur les deux ports.
func (s *Server) agentRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST "+syncPath, reply(s.agent(s.agentSync)))
	mux.HandleFunc("GET /agent/v1/check", reply(s.agent(func(*Agent, *http.Request) (any, error) { return nil, nil })))
	mux.HandleFunc("GET /agent/v1/deployments/{id}/bundle", reply(s.agent(s.agentBundle)))
	mux.HandleFunc("POST /agent/v1/deployments/{id}/report", reply(s.agent(s.agentReport)))
	mux.HandleFunc("POST /agent/v1/discovery", reply(s.agent(s.agentDiscovery)))
}

// ---- Authentification ----

// session.account et login sont vides pour le compte administrateur local.
type session struct {
	exp     time.Time
	seen    time.Time // dernière activité, voir idle.go
	account string    // identifiant stable du compte dans l'annuaire
	login   string
	role    role
	enroll  bool // la double authentification exigée reste à activer : rien d'autre n'est permis
	// Clé API d'une IA. Ces sessions ne vivent que le temps d'une demande.
	keyID, keyName string
	// Secret TOTP proposé à cette session, en attente d'un premier code.
	setup    []byte
	setupExp time.Time
}

// cookieName diffère pendant un essai : un navigateur ne sépare pas les ports, et l'essai fermerait la session du vrai serveur.
func (s *Server) cookieName() string {
	if s.cfg.Trial {
		return "__Host-cm-essai"
	}
	return "__Host-cm"
}

func (x session) local() bool { return x.account == "" }

type auth struct {
	mu       sync.Mutex
	sessions map[string]session
	failures map[string][]time.Time
	slots    chan struct{} // limite le calcul simultané des empreintes de mots de passe
	started  time.Time
	owners   map[string]time.Time   // dernière confirmation par l'annuaire des comptes ayant des clés API
	actions  map[string][]time.Time // actions récentes, par clé API
	sources  map[keySource]bool     // adresses d'où chaque clé API a déjà servi
}

const (
	sessionTTL  = 8 * time.Hour
	failWindow  = 15 * time.Minute
	maxFailures = 5
)

func newAuth() *auth {
	return &auth{sessions: map[string]session{}, failures: map[string][]time.Time{}, slots: make(chan struct{}, 2),
		started: time.Now(), owners: map[string]time.Time{}, actions: map[string][]time.Time{}, sources: map[keySource]bool{}}
}

func clientIP(r *http.Request) string { h, _, _ := net.SplitHostPort(r.RemoteAddr); return h }

// realIP renvoie l'adresse du visiteur. X-Forwarded-For n'est cru que s'il vient d'un proxy déclaré
// dans trusted_proxies, et se lit depuis la fin : le début est écrit par le visiteur lui-même.
func realIP(r *http.Request, proxies []netip.Prefix) string {
	ip := clientIP(r)
	trusted := func(s string) bool {
		a, err := netip.ParseAddr(s)
		return err == nil && slices.ContainsFunc(proxies, func(p netip.Prefix) bool { return p.Contains(a.Unmap().WithZone("")) })
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0 && trusted(ip); i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		ip = a.Unmap().WithZone("").String()
	}
	return ip
}

// limitKey regroupe les adresses IPv6 par réseau /64 : une seule machine en possède des milliards.
func limitKey(r *http.Request) string { return groupIP(clientIP(r)) }

func groupIP(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	if a = a.Unmap().WithZone(""); a.Is4() {
		return a.String()
	}
	p, _ := a.Prefix(64)
	return p.String()
}

// allowed compte l'essai avant de le vérifier, pour qu'une rafale ne passe pas.
func (a *auth) allowed(ip string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	for k, ts := range a.failures {
		ts = slices.DeleteFunc(ts, func(t time.Time) bool { return now.Sub(t) > failWindow })
		if len(ts) == 0 {
			delete(a.failures, k)
		} else {
			a.failures[k] = ts
		}
	}
	if len(a.failures[ip]) >= maxFailures {
		return false
	}
	a.failures[ip] = append(a.failures[ip], now)
	return true
}

// refund annule le dernier essai : une panne de l'annuaire n'est pas un mot de passe faux.
func (a *auth) refund(ip string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if n := len(a.failures[ip]); n > 0 {
		a.failures[ip] = a.failures[ip][:n-1]
	}
}

func (a *auth) forgive(ip string) { a.mu.Lock(); delete(a.failures, ip); a.mu.Unlock() }

func (s *Server) csrf(h handler) handler {
	return func(w http.ResponseWriter, r *http.Request) (any, error) {
		if r.Method != "GET" && r.Header.Get("X-Certmanager") != "1" {
			return nil, httpError{403, "requête refusée"}
		}
		return h(w, r)
	}
}

// allow laisse passer les sessions dont le rôle suffit.
func (s *Server) allow(min role, h handler) handler {
	return func(w http.ResponseWriter, r *http.Request) (any, error) {
		x, ok := s.session(r)
		if !ok {
			return nil, httpError{401, "connectez-vous"}
		}
		s.touch(r)
		if min > roleNone {
			if s.mustChange(r) {
				return nil, httpError{403, "changez d'abord le mot de passe de départ"}
			}
			if x.enroll {
				return nil, httpError{403, "activez d'abord la double authentification"}
			}
			if x.role < min {
				return nil, errRole
			}
		}
		return h(w, r)
	}
}

// mustChange indique que la session vient du mot de passe de départ, encore à changer.
func (s *Server) mustChange(r *http.Request) bool {
	x, ok := s.session(r)
	return ok && x.local() && s.store.View().MustChange
}

func (s *Server) session(r *http.Request) (session, bool) {
	if x, ok := r.Context().Value(sessionKey{}).(session); ok { // posée par withKey seulement
		return x, true
	}
	c, err := r.Cookie(s.cookieName())
	if err != nil {
		return session{}, false
	}
	idle := s.store.View().idleMinutes()
	s.auth.mu.Lock()
	defer s.auth.mu.Unlock()
	x, ok := s.auth.sessions[hashToken(c.Value)]
	return x, ok && x.open(time.Now(), idle)
}

// who nomme l'auteur d'une action dans le journal.
func (s *Server) who(r *http.Request) string {
	x, _ := s.session(r)
	if x.keyID != "" {
		return fmt.Sprintf("la clé API %q", x.keyName)
	}
	if !x.local() {
		return x.login
	}
	return localAdmin
}

// confirm redemande le mot de passe du compte connecté avant une action sensible.
func (s *Server) confirm(r *http.Request, pw string) error {
	x, ok := s.session(r)
	if !ok {
		return httpError{401, "connectez-vous"}
	}
	if x.keyID != "" { // une IA n'a pas de mot de passe à confirmer
		return errRole
	}
	if x.local() {
		return s.verifyPassword(r, pw)
	}
	u, err := s.verifyLDAP(r, x.login, pw)
	if err != nil {
		return err
	}
	// L'annuaire vient d'être relu : un droit retiré depuis la connexion s'applique tout de suite.
	if u.id != x.account {
		return errRefused
	}
	if u.role != x.role {
		s.setRole(u)
	}
	if u.role < x.role {
		return errRole
	}
	return nil
}

func (s *Server) verifyLDAP(r *http.Request, login, pw string) (ldapUser, error) {
	ip, key := clientIP(r), limitKey(r)
	if !s.auth.allowed(key) {
		return ldapUser{}, httpError{429, "trop d'essais : réessayez dans 15 minutes"}
	}
	u, err := s.ldapVerify(login, pw)
	if err == nil {
		s.auth.forgive(key)
		return u, nil
	}
	if errors.Is(err, errRefused) {
		if len(login) > 100 {
			login = login[:100]
		}
		s.eventBy(r, "warn", "Connexion refusée pour %q depuis %s", login, ip)
		return ldapUser{}, err
	}
	s.auth.refund(key)
	log.Printf("annuaire : %v", err)
	return ldapUser{}, httpError{502, "l'annuaire ne répond pas correctement. Connectez-vous avec le compte administrateur local, puis vérifiez les réglages"}
}

func (s *Server) dropLDAPSessions() {
	s.dropSessions(func(x session) bool { return !x.local() })
}

func (s *Server) dropSessions(match func(session) bool) {
	s.auth.mu.Lock()
	defer s.auth.mu.Unlock()
	for k, x := range s.auth.sessions {
		if match(x) {
			delete(s.auth.sessions, k)
		}
	}
}

// loginOptions dit à la page de connexion si les comptes d'un annuaire sont acceptés.
func (s *Server) loginOptions(http.ResponseWriter, *http.Request) (any, error) {
	return map[string]bool{"ldap": s.store.View().LDAP != nil}, nil
}

var (
	errPassword = httpError{403, "mot de passe incorrect"}
	errLogin    = httpError{403, "identifiant ou mot de passe incorrect"}
)

func (s *Server) verifyPassword(r *http.Request, pw string) error {
	ip, key := clientIP(r), limitKey(r)
	if !s.auth.allowed(key) {
		return httpError{429, "trop d'essais : réessayez dans 15 minutes"}
	}
	select {
	case s.auth.slots <- struct{}{}:
	case <-r.Context().Done(): // le visiteur est parti : inutile de garder sa place
		return httpError{429, "trop d'essais : réessayez dans 15 minutes"}
	}
	ok := checkPassword(s.store.View().AdminHash, pw)
	<-s.auth.slots
	if !ok {
		s.eventBy(r, "warn", "Mot de passe refusé depuis %s", ip)
		return errPassword
	}
	s.auth.forgive(key)
	return nil
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) (any, error) {
	var in struct{ Login, Password, Code string }
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	x := session{role: roleAdmin} // login vide : c'est l'administrateur local (voir l'invariant plus haut)
	var err error
	// Un identifiant vide désigne aussi le compte local, comme avant la 1.12.
	if login := strings.TrimSpace(in.Login); login != "" && !strings.EqualFold(login, adminLogin) {
		var u ldapUser
		u, err = s.verifyLDAP(r, login, in.Password)
		x = session{account: u.id, login: u.name, role: u.role}
		if errors.Is(err, errRefused) && s.store.View().LDAP == nil {
			err = errLogin
		}
	} else {
		err = s.verifyPassword(r, in.Password)
		if errors.Is(err, errPassword) {
			err = errLogin
		}
	}
	if err != nil {
		return nil, err
	}
	if s.store.View().totp(x.account) != nil {
		if strings.TrimSpace(in.Code) == "" {
			return map[string]bool{"totp": true}, nil // la page demande le code
		}
		if err := s.verifyCode(r, x.account, in.Code); err != nil {
			return nil, err
		}
		if err := s.seen(x); err != nil {
			return nil, err
		}
	} else {
		// La double authentification est exigée de tous les comptes, y compris l'administrateur local :
		// sans code encore enregistré, la session doit d'abord l'activer.
		x.enroll = true
	}
	x.seen = time.Now()
	x.exp = x.seen.Add(sessionTTL)
	if x.enroll {
		x.exp = x.seen.Add(setupTTL)
	}
	tok, idle := newSecret(), s.store.View().idleMinutes()
	s.auth.mu.Lock()
	for k, o := range s.auth.sessions {
		if !o.open(x.seen, idle) {
			delete(s.auth.sessions, k)
		}
	}
	s.auth.sessions[hashToken(tok)] = x
	s.auth.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: s.cookieName(), Value: tok, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(sessionTTL.Seconds())})
	if x.local() {
		s.eventBy(r, "info", "Connexion de %s depuis %s", localAdmin, clientIP(r))
	} else if !x.enroll {
		s.eventBy(r, "info", "Connexion de %s (%s) depuis %s", x.login, x.role, clientIP(r))
	}
	return nil, nil
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) (any, error) {
	if c, err := r.Cookie(s.cookieName()); err == nil {
		s.auth.mu.Lock()
		delete(s.auth.sessions, hashToken(c.Value))
		s.auth.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: s.cookieName(), Path: "/", Secure: true, HttpOnly: true, MaxAge: -1})
	return nil, nil
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Current, Next string
		CAYears       int // durée de l'autorité interne, à la première connexion seulement
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	// À la première connexion, le mot de passe se change avant d'activer la double authentification,
	// donc l'enrôlement en attente ne bloque pas ce changement-là.
	if x, _ := s.session(r); x.role < roleAdmin || (x.enroll && !s.mustChange(r)) {
		return nil, errRole
	}
	if len([]rune(in.Next)) < 12 {
		return nil, bad("le nouveau mot de passe doit compter au moins 12 caractères")
	}
	// À la première connexion, le mot de passe de départ vient d'être saisi : il n'est pas redemandé.
	first := s.mustChange(r)
	if !first {
		if err := s.verifyPassword(r, in.Current); err != nil {
			return nil, err
		}
	}
	// Avant le mot de passe : en cas d'échec, l'étape est à refaire en entier.
	if first && in.CAYears != 0 {
		if !slices.Contains(caChoices, in.CAYears) {
			return nil, errCAYears
		}
		if err := s.chooseCAYears(in.CAYears); err != nil {
			return nil, err
		}
	}
	h := hashPassword(in.Next)
	if err := s.store.Update(func(d *DB) error {
		if first && !d.MustChange { // changé entre-temps par une autre session
			return httpError{401, "connectez-vous"}
		}
		d.AdminHash, d.MustChange = h, false
		return nil
	}); err != nil {
		return nil, err
	}
	// Les autres sessions sont fermées.
	c, _ := r.Cookie(s.cookieName())
	keep := hashToken(c.Value)
	s.auth.mu.Lock()
	for k := range s.auth.sessions {
		if k != keep {
			delete(s.auth.sessions, k)
		}
	}
	s.auth.mu.Unlock()
	os.Remove(filepath.Join(s.cfg.DataDir, initialPwFile))
	s.eventBy(r, "info", "Mot de passe administrateur modifié")
	return nil, nil
}

// ---- État pour l'interface (jamais de clé privée) ----

type versionView struct {
	ID          string    `json:"id"`
	CreatedAt   time.Time `json:"createdAt"`
	Fingerprint string    `json:"fingerprint"`
	Thumbprint  string    `json:"thumbprint"`
	NotBefore   time.Time `json:"notBefore"`
	NotAfter    time.Time `json:"notAfter"`
	IssuerCN    string    `json:"issuerCn"`
	PEM         string    `json:"pem"`
	Revoked     bool      `json:"revoked"`
}

type certView struct {
	ID        string       `json:"id"`
	Name      string       `json:"name"`
	Source    string       `json:"source"`
	Issuer    string       `json:"issuer"`
	Domains   []string     `json:"domains"`
	AutoRenew bool         `json:"autoRenew"`
	RenewDays int          `json:"renewDays"`
	RenewAt   *time.Time   `json:"renewAt"`
	Replacing bool         `json:"replacing"` // révoqué, son remplaçant sera redemandé jusqu'à l'obtenir
	Current   *versionView `json:"current"`
	CSR       string       `json:"csr"`
	LastError string       `json:"lastError"`
	Busy      bool         `json:"busy"`
	CanRevoke bool         `json:"canRevoke"`
}

type agentView struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	OS       string    `json:"os"`
	Arch     string    `json:"arch"`
	Version  string    `json:"version"`
	Hooks    []string  `json:"hooks"`
	LastSeen time.Time `json:"lastSeen"`
	Online   bool      `json:"online"`
	// Nouvelle version : « auto » si l'agent sait l'installer seul, « manual » sinon, vide s'il est à jour.
	Upgrade string       `json:"upgrade"`
	Update  *AgentUpdate `json:"update"`
	Sites   int          `json:"sites"` // sites trouvés que Certmanager peut gérer
	Address string       `json:"address"`
	// Adresses nouvelles, à confirmer par un administrateur.
	NewAddresses []AgentAddress `json:"newAddresses"`
	Clones       []cloneView    `json:"clones"`
	Suspended    bool           `json:"suspended"` // à relier à nouveau
	Outside      bool           `json:"outside"`   // passe par le port des machines extérieures
}

type issuerView struct {
	Name    string `json:"name"`
	Type    string `json:"type"` // acme, command ou local_ca pour server.json, managed pour l'interface
	Staging bool   `json:"staging"`
	// Pour les sources de l'interface : le fournisseur DNS, et l'autorité si ce n'est pas Let's Encrypt.
	Provider  string `json:"provider,omitempty"`
	Authority string `json:"authority,omitempty"`
	// Vrai seulement quand l'autorité est Let's Encrypt : une autre autorité ACME ne doit pas porter son logo.
	LetsEncrypt bool     `json:"letsEncrypt"`
	Zones       []string `json:"zones,omitempty"` // domaines ouverts par la clé DNS, pour les administrateurs
	// Autorité interne : son certificat, à installer sur les postes. Editable si elle a été créée dans l'interface.
	CA       *authorityView `json:"ca,omitempty"`
	Editable bool           `json:"editable,omitempty"`
}

func (s *Server) state(_ http.ResponseWriter, r *http.Request) (any, error) {
	if s.mustChange(r) {
		return map[string]bool{"mustChange": true, "chooseCa": s.caUnused(s.store.View())}, nil
	}
	me, _ := s.session(r)
	if me.enroll {
		return map[string]any{"mustEnroll": true, "login": me.login}, nil
	}
	db := s.store.View()
	certs, agents, deps := []certView{}, []agentView{}, []*Deployment{}
	for _, c := range db.Certificates {
		cv := certView{ID: c.ID, Name: c.Name, Source: c.Source, Issuer: c.Issuer, Domains: c.Domains, AutoRenew: c.AutoRenew,
			RenewDays: c.RenewDays, CSR: c.PendingCSR, LastError: c.LastError}
		_, cv.Busy = s.inflight.Load(c.ID)
		if v := c.Current(); v != nil {
			cv.Current = &versionView{v.ID, v.CreatedAt, v.Fingerprint, v.Thumbprint, v.NotBefore, v.NotAfter, v.IssuerCN, v.LeafPEM + v.ChainPEM, v.revoked()}
			cv.CanRevoke = me.role >= roleAdmin && s.canRevoke(c)
			cv.Replacing = v.revoked() && c.automatic()
			if c.Source == "issuer" && c.AutoRenew && !v.revoked() {
				t := c.RenewAt()
				cv.RenewAt = &t
			}
		}
		certs = append(certs, cv)
	}
	for _, a := range db.Agents {
		agents = append(agents, agentView{a.ID, a.Name, a.OS, a.Arch, a.Version, a.Hooks, a.LastSeen, time.Since(a.LastSeen) < onlineFor, upgrade(a), a.Update, s.manageable(db, a.ID),
			a.address(), a.pendingAddresses(), a.cloneViews(), a.Suspended, a.Outside})
	}
	for _, d := range db.Deployments {
		deps = append(deps, d)
	}
	issuers := []issuerView{}
	for _, i := range s.cfg.Issuers {
		issuers = append(issuers, issuerView{Name: i.Name, Type: i.Type, LetsEncrypt: i.Type == "acme" && isLetsEncrypt(i.Directory),
			CA: s.authorityViewOf(i.Name)})
	}
	for _, a := range db.Authorities {
		issuers = append(issuers, issuerView{Name: a.Name, Type: "local_ca", CA: s.authorityViewOf(a.Name), Editable: true})
	}
	for _, m := range db.Issuers {
		v := issuerView{Name: m.Name, Type: "managed", Provider: m.provider(), Staging: m.Staging, LetsEncrypt: m.Directory == ""}
		if m.Directory != "" {
			v.Authority = m.authority()
		}
		if me.role >= roleAdmin {
			v.Zones = m.Zones
		}
		issuers = append(issuers, v)
	}
	ev := slices.Clone(db.Events)
	slices.Reverse(ev)
	if len(ev) > 200 {
		ev = ev[:200]
	}
	out := map[string]any{"certs": certs, "agents": agents, "deployments": deps, "issuers": issuers, "events": ev,
		"login": me.login, "role": me.role.key(), "totp": totpView(db, me.account), "agentFiles": s.agentFiles(), "now": time.Now().UTC(), "trial": s.cfg.Trial, "idle": db.idleMinutes()}
	if me.role >= roleAdmin { // les réglages ne sont pas envoyés aux autres
		out["trash"], out["pfxDefault"] = db.trashView(), db.PFXPassEnc != ""
		out["alerts"], out["webhook"], out["alertDays"] = s.alertsConfigured(), s.cfg.Alerts.WebhookURL != "", s.alertDays()
		out["mail"], out["mailTexts"], out["notify"] = s.mailView(), s.mailTextsView(), db.topics()
		out["ldap"], out["accounts"] = s.ldapView(), accountsView(db)
		out["keys"], out["siem"] = keysView(db), s.siemView(db)
		out["backup"], out["backupReminder"] = s.backupView(db, time.Now()), db.Backup == nil && !db.BackupQuiet
		out["web"], out["outside"] = webViewOf(db), s.outsideViewOf(db)
		out["serverCa"] = s.serverCAView(db)
		out["serverUpdate"] = s.serverUpdateView(time.Now())
		if s.cfg.CheckUpdates {
			out["update"] = s.update.view(time.Now())
		}
	}
	if r.URL.Query().Has("discovery") { // liste parfois longue : seulement quand l'onglet est ouvert
		out["discovery"] = s.discoveryView(db)
	}
	return out, nil
}

// ---- Certificats ----

func decodeUpload(pemText, keyText, pfx, password string) (*pki.Material, error) {
	if pfx != "" {
		b, err := base64.StdEncoding.DecodeString(pfx)
		if err != nil {
			return nil, bad("fichier PFX mal transmis")
		}
		return pki.ParsePFX(b, password)
	}
	certs, err := pki.ParseCerts([]byte(pemText))
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(keyText) == "" {
		keyText = pemText // clé et certificat dans le même fichier
	}
	key, err := pki.ParseKey([]byte(keyText))
	if err != nil {
		return nil, err
	}
	return pki.Assemble(certs, key)
}

func (s *Server) certImport(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct{ CertID, Name, Pem, Key, Pfx, Password string }
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	m, err := decodeUpload(in.Pem, in.Key, in.Pfx, in.Password)
	if err != nil {
		return nil, err
	}
	certs := append(slices.Clone(m.Chain), m.Leaf)
	if in.CertID != "" {
		c := s.store.View().Certificates[in.CertID]
		if c == nil {
			return nil, errNotFound
		}
		if x, _ := s.session(r); x.role < roleAdmin {
			more, _ := pki.ParseCerts([]byte(in.Pem)) // avec l'autorité elle-même, si elle est jointe
			if err := operatorImport(s.store.View(), c, m, more); err != nil {
				return nil, err
			}
		}
		return nil, s.addVersion(r, c.ID, certs, m.Key, c.Domains)
	}
	c := &Certificate{Name: in.Name, Source: "import", Domains: sans(m.Leaf)}
	if c.Name == "" && len(c.Domains) > 0 {
		c.Name = c.Domains[0]
	}
	if err := s.createCert(c); err != nil {
		return nil, err
	}
	if err := s.addVersion(r, c.ID, certs, m.Key, nil); err != nil {
		s.store.Update(func(d *DB) error { delete(d.Certificates, c.ID); return nil })
		return nil, err
	}
	return map[string]string{"id": c.ID}, nil
}

// operatorImport dit si un opérateur peut remplacer c par m : il choisit la clé, qui part sur toutes les machines. Il renouvelle
// donc un certificat importé, auprès de la même autorité ou d'une autorité reconnue ; le reste revient à un administrateur.
func operatorImport(db *DB, c *Certificate, m *pki.Material, more []*x509.Certificate) error {
	if c.Source != "import" || db.Web != nil && db.Web.CertID == c.ID {
		return httpError{403, "seul un administrateur peut importer une nouvelle version de ce certificat"}
	}
	cur := c.Current()
	if cur == nil {
		return nil
	}
	if trustedLeaf(m) {
		return nil
	}
	old, err := pki.ParseCerts([]byte(cur.LeafPEM + cur.ChainPEM))
	if err != nil {
		return err
	}
	for _, ca := range slices.Concat(old[1:], m.Chain, more) {
		if ca.IsCA && old[0].CheckSignatureFrom(ca) == nil && m.Leaf.CheckSignatureFrom(ca) == nil {
			return nil
		}
	}
	return httpError{403, "ce certificat ne vient pas de la même autorité que le précédent : joignez le certificat de l'autorité, ou demandez à un administrateur"}
}

// trustedLeaf dit si une autorité reconnue par ce serveur a signé le certificat.
func trustedLeaf(m *pki.Material) bool {
	pool := x509.NewCertPool()
	for _, c := range m.Chain {
		pool.AddCert(c)
	}
	_, err := m.Leaf.Verify(x509.VerifyOptions{Intermediates: pool})
	return err == nil
}

func (s *Server) createCert(c *Certificate) error {
	c.Name = strings.TrimSpace(c.Name)
	if c.Name == "" || len(c.Name) > 200 {
		return bad("donnez un nom au certificat")
	}
	c.ID, c.CreatedAt = newID(), time.Now().UTC()
	return s.store.Update(func(d *DB) error {
		if d.nameTaken(c.Name) {
			return bad("un certificat porte déjà le nom %q", c.Name)
		}
		d.Certificates[c.ID] = c
		return nil
	})
}

type certInput struct {
	Name, Issuer, KeyType, Org, Country string
	Domains                             []string
	RenewDays                           int
	Force                               bool // malgré un nom inconnu du DNS
}

func (in *certInput) toCert(source string) (*Certificate, error) {
	doms, err := pki.CleanDomains(in.Domains)
	if err != nil {
		return nil, err
	}
	if !slices.Contains([]string{"", "rsa2048", "rsa4096", "ecdsa"}, in.KeyType) {
		return nil, bad("type de clé inconnu")
	}
	if in.Country != "" && len(in.Country) != 2 {
		return nil, bad("le pays s'écrit en deux lettres, par exemple FR")
	}
	if in.RenewDays < 0 || in.RenewDays > 365 {
		return nil, bad("le délai de renouvellement doit être compris entre 0 et 365 jours")
	}
	if strings.TrimSpace(in.Name) == "" {
		in.Name = doms[0]
	}
	return &Certificate{Name: in.Name, Source: source, Domains: doms, KeyType: in.KeyType, Org: in.Org, Country: in.Country, RenewDays: in.RenewDays}, nil
}

func (s *Server) certIssue(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in certInput
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	c, err := in.toCert("issuer")
	if err != nil {
		return nil, err
	}
	if err := s.canIssue(in.Issuer, c.Domains); err != nil {
		return nil, err
	}
	if !in.Force {
		if list := unknownNames(r.Context(), c.Domains); len(list) > 0 {
			return map[string]any{"unknown": list}, nil
		}
	}
	c.Issuer, c.AutoRenew = in.Issuer, true
	if err := s.createCert(c); err != nil {
		return nil, err
	}
	s.eventBy(r, "info", "Demande du certificat %s auprès de %s", c.Name, c.Issuer)
	s.startIssue(c.ID)
	return map[string]string{"id": c.ID}, nil
}

// pendingCSR crée la clé et la CSR ; l'ancienne version reste en service.
func (s *Server) pendingCSR(c *Certificate) (key, csr string, err error) {
	k, err := pki.NewKey(c.KeyType)
	if err != nil {
		return "", "", err
	}
	der, err := pki.NewCSR(k, c.Domains, c.Org, c.Country)
	if err != nil {
		return "", "", err
	}
	kp, err := pki.KeyPEM(k)
	if err != nil {
		return "", "", err
	}
	return kp, pki.CSRPEM(der), nil
}

func (s *Server) certCSR(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in certInput
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	c, err := in.toCert("csr")
	if err != nil {
		return nil, err
	}
	key, csr, err := s.pendingCSR(c)
	if err != nil {
		return nil, err
	}
	c.PendingCSR = csr
	c.PendingKey = s.store.Seal(key, "pending")
	if err := s.createCert(c); err != nil {
		return nil, err
	}
	s.eventBy(r, "info", "CSR créée pour %s", c.Name)
	return map[string]string{"id": c.ID, "csr": csr}, nil
}

func (s *Server) certComplete(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct{ Pem string }
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	c := s.store.View().Certificates[r.PathValue("id")]
	if c == nil {
		return nil, errNotFound
	}
	if c.PendingKey == "" {
		return nil, bad("aucune CSR en attente pour ce certificat")
	}
	kp, err := s.store.Unseal(c.PendingKey, "pending")
	if err != nil {
		return nil, err
	}
	key, err := pki.ParseKey([]byte(kp))
	if err != nil {
		return nil, err
	}
	certs, err := pki.ParseCerts([]byte(in.Pem))
	if err != nil {
		return nil, err
	}
	return nil, s.addVersion(r, c.ID, certs, key, c.Domains)
}

func (s *Server) certRenew(_ http.ResponseWriter, r *http.Request) (any, error) {
	c := s.store.View().Certificates[r.PathValue("id")]
	if c == nil {
		return nil, errNotFound
	}
	switch c.Source {
	case "issuer":
		if !s.startIssue(c.ID) {
			return nil, bad("une demande est déjà en cours")
		}
		s.eventBy(r, "info", "Renouvellement de %s demandé", c.Name)
		return nil, nil
	case "csr":
		if c.PendingCSR != "" {
			return map[string]string{"csr": c.PendingCSR}, nil
		}
		key, csr, err := s.pendingCSR(c)
		if err != nil {
			return nil, err
		}
		err = s.store.Update(func(d *DB) error {
			x := d.Certificates[c.ID]
			if x == nil {
				return errNotFound
			}
			x.PendingKey, x.PendingCSR = s.store.Seal(key, "pending"), csr
			return nil
		})
		if err == nil {
			s.eventBy(r, "info", "CSR de renouvellement créée pour %s", c.Name)
		}
		return map[string]string{"csr": csr}, err
	}
	return nil, bad("ce certificat a été importé : importez sa nouvelle version")
}

func (s *Server) certSettings(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		AutoRenew bool
		RenewDays int
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	if in.RenewDays < 0 || in.RenewDays > 365 {
		return nil, bad("le délai de renouvellement doit être compris entre 0 et 365 jours")
	}
	name := ""
	err := s.store.Update(func(d *DB) error {
		c := d.Certificates[r.PathValue("id")]
		if c == nil {
			return errNotFound
		}
		c.AutoRenew, c.RenewDays, name = in.AutoRenew && c.Source == "issuer", in.RenewDays, c.Name
		return nil
	})
	if err == nil {
		s.eventBy(r, "info", "Réglages de renouvellement modifiés pour %s", name)
	}
	return nil, err
}

// ---- Serveurs et déploiements ----

func (s *Server) tokenCreate(_ http.ResponseWriter, r *http.Request) (any, error) {
	tok := newSecret()
	err := s.store.Update(func(d *DB) error {
		d.Tokens = slices.DeleteFunc(d.Tokens, func(t Token) bool { return time.Now().After(t.ExpiresAt) })
		d.Tokens = append(d.Tokens, Token{hashToken(tok), time.Now().UTC().Add(enrollTTL)})
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.eventBy(r, "info", "Code d'enrôlement créé")
	return s.commands(func(server string) string { return "enroll --server " + server + " --token " + tok }, hashToken(tok)), nil
}

func (s *Server) agentDelete(_ http.ResponseWriter, r *http.Request) (any, error) {
	id, name := r.PathValue("id"), ""
	err := s.store.Update(func(d *DB) error {
		a := d.Agents[id]
		if a == nil {
			return errNotFound
		}
		name = a.Name
		delete(d.Agents, id)
		for k, x := range d.Deployments {
			if x.AgentID == id {
				delete(d.Deployments, k)
			}
		}
		return nil
	})
	if err == nil {
		if err := s.disco.update(func(d *discoveryData) { delete(d.Agents, id); delete(d.Requests, id) }); err != nil {
			log.Printf("inventaire de %s non effacé : %v", name, err)
		}
		s.eventBy(r, "warn", "Serveur %s retiré, son accès est révoqué", name)
	}
	return nil, err
}

var fileParams = []string{"cert_path", "key_path", "chain_path", "combined_path", "p12_path", "owner", "group", "hook", "verify"}

// kinds liste les paramètres acceptés par type d'installation.
var kinds = map[string][]string{
	"nginx":    fileParams,
	"apache":   fileParams,
	"haproxy":  fileParams,
	"files":    fileParams,
	"iis":      {"site", "port", "host", "verify"},
	"rdp":      {},
	"winstore": {"hook", "verify"},
}

func (s *Server) deployCreate(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		CertID, AgentID, Kind string
		Params                map[string]string
		Force                 bool // malgré les problèmes relevés par checkTarget
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	allowed, ok := kinds[in.Kind]
	if !ok {
		return nil, bad("type d'installation inconnu")
	}
	params := map[string]string{}
	for k, v := range in.Params {
		if v = strings.TrimSpace(v); v == "" {
			continue
		}
		if !slices.Contains(allowed, k) {
			return nil, bad("paramètre %q inconnu pour ce type", k)
		}
		if len(v) > 500 || strings.ContainsAny(v, "\r\n\x00") {
			return nil, bad("paramètre %q invalide", k)
		}
		params[k] = v
	}
	// Sinon, un opérateur ayant un compte sur la machine pourrait s'y rendre propriétaire de la clé privée.
	if x, _ := s.session(r); x.role < roleAdmin && (params["owner"] != "" || params["group"] != "") {
		return nil, httpError{403, "seul un administrateur peut choisir le propriétaire ou le groupe des fichiers"}
	}
	// Choisir librement où l'agent écrit est réservé aux administrateurs : un opérateur passe par un site géré
	// ou le magasin Windows, où l'agent décide lui-même des chemins.
	if x, _ := s.session(r); x.role < roleAdmin {
		for _, k := range []string{"cert_path", "key_path", "chain_path", "combined_path", "p12_path"} {
			if params[k] != "" {
				return nil, httpError{403, "seul un administrateur peut indiquer un chemin de fichier : un opérateur installe par un site géré"}
			}
		}
	}
	has := func(ks ...string) bool {
		return slices.ContainsFunc(ks, func(k string) bool { return params[k] != "" })
	}
	if in.Kind == "iis" && !has("site") {
		return nil, bad("indiquez le nom du site IIS")
	}
	if allowed != nil && slices.Contains(allowed, "cert_path") {
		if !has("cert_path", "combined_path", "p12_path") {
			return nil, bad("indiquez au moins un fichier de certificat à écrire")
		}
		if has("cert_path") != has("key_path") {
			return nil, bad("le certificat et la clé vont ensemble : indiquez les deux chemins")
		}
	}
	if !in.Force {
		if list := checkTarget(s.store.View().Agents[in.AgentID], in.Kind, params); len(list) > 0 {
			return map[string]any{"problems": list}, nil
		}
	}
	dep := &Deployment{ID: newID(), CertID: in.CertID, AgentID: in.AgentID, Kind: in.Kind, Params: params, Generation: 1,
		Status: "pending", UpdatedAt: time.Now().UTC()}
	var cn, an string
	err := s.store.Update(func(d *DB) error {
		c, a := d.Certificates[in.CertID], d.Agents[in.AgentID]
		if c == nil || a == nil {
			return bad("choisissez un certificat et un serveur")
		}
		if v := c.Current(); v != nil {
			if v.revoked() {
				return errRevoked
			}
			if err := v.expired(); err != nil {
				return err
			}
		}
		if slices.Contains([]string{"iis", "rdp", "winstore"}, in.Kind) && a.OS != "windows" {
			return bad("ce type d'installation n'existe que sous Windows")
		}
		for _, x := range d.Deployments {
			if x.AgentID != in.AgentID {
				continue
			}
			for _, k := range []string{"cert_path", "key_path", "chain_path", "combined_path", "p12_path"} {
				for _, k2 := range []string{"cert_path", "key_path", "chain_path", "combined_path", "p12_path"} {
					if params[k] != "" && params[k] == x.Params[k2] {
						return bad("un autre déploiement écrit déjà %s sur ce serveur", params[k])
					}
				}
			}
			if x.Kind == in.Kind && (in.Kind == "rdp" || in.Kind == "iis" && x.Params["site"] == params["site"] &&
				cmp.Or(x.Params["port"], "443") == cmp.Or(params["port"], "443") && x.Params["host"] == params["host"]) {
				return bad("ce service reçoit déjà un certificat sur ce serveur")
			}
		}
		cn, an = c.Name, a.Name
		d.Deployments[dep.ID] = dep
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.eventBy(r, "info", "Déploiement de %s sur %s programmé (%s)", cn, an, in.Kind)
	return map[string]string{"id": dep.ID}, nil
}

func (s *Server) deployAgain(_ http.ResponseWriter, r *http.Request) (any, error) {
	me, _ := s.session(r)
	cert, server := "", ""
	err := s.store.Update(func(d *DB) error {
		x := d.Deployments[r.PathValue("id")]
		if x == nil {
			return errNotFound
		}
		// Ce nouvel essai changerait la configuration du service web : une IA ou un opérateur ne peut pas le décider.
		if x.Params["site_id"] != "" && x.AppliedID == "" && (me.role < roleAdmin || me.keyID != "") {
			return httpError{403, "seul un administrateur, depuis l'interface, peut relancer la première installation sur un site"}
		}
		if x.Params["undo"] != "" {
			return bad("un retour à l'ancien certificat est en cours")
		}
		if c := d.Certificates[x.CertID]; c != nil {
			if v := c.Current(); v != nil {
				if err := v.expired(); err != nil {
					return err
				}
			}
			cert = c.Name
		}
		if a := d.Agents[x.AgentID]; a != nil {
			server = a.Name
		}
		x.Generation++
		x.Status, x.Message, x.UpdatedAt = "pending", "", time.Now().UTC()
		return nil
	})
	if err == nil {
		s.eventBy(r, "info", "Nouvelle installation de %s sur %s demandée par %s", cert, server, s.who(r))
	}
	return nil, err
}

func (s *Server) deployDelete(_ http.ResponseWriter, r *http.Request) (any, error) {
	err := s.store.Update(func(d *DB) error {
		if d.Deployments[r.PathValue("id")] == nil {
			return errNotFound
		}
		delete(d.Deployments, r.PathValue("id"))
		return nil
	})
	if err == nil {
		s.eventBy(r, "warn", "Déploiement retiré (les fichiers restent en place sur le serveur)")
	}
	return nil, err
}

func (s *Server) alertTest(http.ResponseWriter, *http.Request) (any, error) {
	if !s.alertsConfigured() {
		return nil, bad("aucune alerte n'est configurée")
	}
	return nil, s.notify(alert{topic: mailTest, msg: "Ceci est une alerte de test."})
}

// ---- API des agents ----

type agentHandler func(a *Agent, r *http.Request) (any, error)

// authAgent reconnaît un agent relié, et la machine qui a le droit de s'en servir.
func (s *Server) authAgent(r *http.Request) (*Agent, error) {
	id, secret, _ := strings.Cut(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), ".")
	a := s.store.View().Agents[id]
	// Le secret est aléatoire (256 bits) : comparer les empreintes suffit.
	if a == nil || secret == "" || a.SecretHash != hashToken(secret) {
		return nil, httpError{401, "agent inconnu ou révoqué"}
	}
	if a.Suspended {
		return nil, errSuspended
	}
	// Le passage principal contrôle la machine lui-même : c'est là que le ticket change.
	if r.URL.Path != syncPath && !a.holds(r.Header.Get(proto.TicketHeader)) {
		return nil, errClone
	}
	return a, nil
}

func (s *Server) agent(h agentHandler) handler {
	return func(_ http.ResponseWriter, r *http.Request) (any, error) {
		a, err := s.authAgent(r)
		if err != nil {
			return nil, err
		}
		if r.URL.Path != syncPath {
			if err := s.noteAddress(a, r); err != nil {
				return nil, err
			}
		}
		return h(a, r)
	}
}

func (s *Server) agentEnroll(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in proto.EnrollRequest
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 200 || (in.OS != "linux" && in.OS != "windows") {
		return nil, bad("nom ou système invalide")
	}
	// Contrôle rapide avant de toucher à la base : cette adresse est ouverte à tous.
	valid := func(d *DB) int {
		h := hashToken(in.Token)
		return slices.IndexFunc(d.Tokens, func(t Token) bool { return t.Hash == h && time.Now().Before(t.ExpiresAt) })
	}
	errToken := httpError{403, "code d'enrôlement invalide, expiré ou déjà utilisé"}
	if valid(s.store.View()) < 0 {
		return nil, errToken
	}
	secret := newSecret()
	a := &Agent{ID: newID(), Name: in.Name, OS: in.OS, Arch: clip(in.Arch, 50), Version: clip(in.Version, 50), SecretHash: hashToken(secret),
		CreatedAt: time.Now().UTC(), LastSeen: time.Now().UTC(), Outside: fromOutside(r)}
	a.seenFrom(limitKey(r))
	err := s.store.Update(func(d *DB) error {
		i := valid(d) // relu sous verrou : un code ne sert qu'une fois
		if i < 0 {
			return errToken
		}
		for _, x := range d.Agents {
			if strings.EqualFold(x.Name, a.Name) {
				return httpError{409, fmt.Sprintf("un serveur nommé %q existe déjà : retirez-le, ou utilisez --name", a.Name)}
			}
		}
		d.Tokens = slices.Delete(d.Tokens, i, i+1)
		d.Agents[a.ID] = a
		d.forgetClone(in.Machine)
		return nil
	})
	if err != nil {
		log.Printf("enrôlement refusé depuis %s : %v", clientIP(r), err)
		return nil, err
	}
	s.eventBy(r, "info", "Serveur %s ajouté (%s) depuis %s", a.Name, a.OS, clientIP(r))
	return proto.EnrollResponse{AgentID: a.ID, Secret: secret}, nil
}

func (s *Server) agentSync(a *Agent, r *http.Request) (any, error) {
	var in proto.SyncRequest
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	// Une machine compromise ne doit pas pouvoir faire grossir la base.
	in.Version, in.Hooks = clip(in.Version, 50), in.Hooks[:min(len(in.Hooks), 100)]
	for i, h := range in.Hooks {
		in.Hooks[i] = clip(h, 200)
	}
	if err := s.checkMachine(a, in.Machine, r); err != nil {
		return nil, err
	}
	if err := s.noteAddress(a, r); err != nil {
		return nil, err
	}
	back := false
	var done *AgentUpdate
	if err := s.store.Update(func(d *DB) error {
		x := d.Agents[a.ID]
		if x == nil {
			return httpError{401, "agent révoqué"}
		}
		back = x.OfflineAlert
		x.LastSeen, x.Version, x.Hooks, x.OfflineAlert = time.Now().UTC(), in.Version, in.Hooks, false
		x.Outside = fromOutside(r)
		x.Target = clipTarget(in.Target)
		x.CAs, x.RelinkHash = clipCAs(in.CAs), ""
		for id, dep := range d.Deployments {
			if dep.AgentID == a.ID && dep.Params["site_id"] != "" {
				dep.OldGone = slices.Contains(in.OldGone, id)
			}
		}
		done = x.updated(in.UpdateFailure)
		return nil
	}); err != nil {
		return nil, err
	}
	if back {
		s.event("info", "Le serveur %s répond de nouveau", a.Name)
	}
	if done != nil && done.Failed {
		s.event("error", "Échec de la mise à jour de l'agent de %s : %s", a.Name, done.Message)
	} else if done != nil {
		s.event("info", "Agent de %s mis à jour en version %s", a.Name, in.Version)
	}
	db := s.store.View()
	out := proto.SyncResponse{Deployments: []proto.Deployment{}, Discover: s.disco.request(a.ID), Update: offer(db.Agents[a.ID]), Trust: s.trustFor(db, db.Agents[a.ID])}
	for _, d := range db.Deployments {
		c := db.Certificates[d.CertID]
		if d.AgentID != a.ID || c == nil || c.Current() == nil {
			continue
		}
		if d.Params["site_id"] != "" && (!canManage(in.Version) || d.Params["container"] != "" && !canDocker(in.Version)) { // un agent plus ancien ne changerait pas la configuration
			continue
		}
		out.Deployments = append(out.Deployments, proto.Deployment{ID: d.ID, Kind: d.Kind, Params: d.Params,
			VersionID: c.Current().ID, Generation: d.Generation})
	}
	return out, nil
}

func (s *Server) agentBundle(a *Agent, r *http.Request) (any, error) {
	db := s.store.View()
	d := db.Deployments[r.PathValue("id")]
	if d == nil || d.AgentID != a.ID {
		return nil, errNotFound
	}
	c := db.Certificates[d.CertID]
	if c == nil || c.Current() == nil {
		return nil, errNotFound
	}
	v := c.Current()
	if err := v.expired(); err != nil {
		return nil, s.refuseExpired(a, d, c, err)
	}
	key, err := s.store.Unseal(v.KeyEnc, "key:"+v.ID)
	if err != nil {
		return nil, err
	}
	s.event("info", "Certificat %s remis à %s", c.Name, a.Name)
	return proto.Bundle{VersionID: v.ID, LeafPEM: v.LeafPEM, ChainPEM: v.ChainPEM, KeyPEM: key, Fingerprint: v.Fingerprint,
		Domains: c.Domains, Name: c.Name}, nil
}

// refuseExpired note l'échec une seule fois : l'agent redemande le certificat à chaque passage.
func (s *Server) refuseExpired(a *Agent, d *Deployment, c *Certificate, cause error) error {
	changed := false
	if err := s.store.Update(func(db *DB) error {
		x := db.Deployments[d.ID]
		if x == nil || x.CertID != c.ID || x.Status == "failed" && x.Message == cause.Error() {
			return nil
		}
		x.Status, x.Message, x.UpdatedAt, changed = "failed", cause.Error(), time.Now().UTC(), true
		return nil
	}); err != nil {
		return err
	}
	if changed {
		s.event("error", "Échec de l'installation de %s sur %s : %s", c.Name, a.Name, cause.Error())
	}
	return cause
}

func (s *Server) agentReport(a *Agent, r *http.Request) (any, error) {
	var in proto.Report
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	if len(in.Message) > 4000 {
		in.Message = strings.ToValidUTF8(in.Message[:4000], "")
	}
	name, site, changed, undone := "", "", false, false
	err := s.store.Update(func(d *DB) error {
		x := d.Deployments[r.PathValue("id")]
		if x == nil || x.AgentID != a.ID {
			return errNotFound
		}
		c := d.Certificates[x.CertID]
		// Un rapport en retard ne doit pas masquer une version plus récente.
		if c == nil || c.Current() == nil || c.Current().ID != in.VersionID || x.Generation != in.Generation {
			return nil
		}
		st := "failed"
		if in.OK {
			st, x.AppliedID = "ok", in.VersionID
		}
		if x.Params["undo"] != "" {
			undone, site = true, x.Params["site_name"]
			if in.OK {
				delete(d.Deployments, x.ID)
				return nil
			}
			delete(x.Params, "undo")
			x.AppliedID = c.Current().ID
		}
		changed = x.Status != st || x.Message != in.Message
		x.Status, x.Message, x.UpdatedAt = st, in.Message, time.Now().UTC()
		name = c.Name
		return nil
	})
	if err == nil && undone {
		if in.OK {
			s.event("info", "Site %s remis avec son ancien certificat sur %s", site, a.Name)
		} else {
			s.event("error", "Le site %s de %s n'a pas pu revenir à son ancien certificat : %s", site, a.Name, in.Message)
		}
	} else if err == nil && changed {
		if in.OK {
			s.success(r, "%s installé sur %s", name, a.Name)
		} else {
			s.event("error", "Échec de l'installation de %s sur %s : %s", name, a.Name, in.Message)
		}
	}
	return nil, err
}
