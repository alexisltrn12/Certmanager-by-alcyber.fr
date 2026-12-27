package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"certmanager/internal/pki"
)

// Le port des machines extérieures est fait pour être ouvert à tout Internet. Il ne connaît que les adresses des agents :
// ni page, ni connexion, ni IA. Un inconnu n'y obtient rien, pas même l'agent, et ne peut ni remplir la base ou le journal,
// ni gêner le port principal. Il est fermé tant qu'un administrateur ne l'a pas réglé.

const (
	outsideAddr       = ":8444"
	outsidePortNumber = 8444
	outsideConns      = 2000     // connexions simultanées : de la marge pour que quelques adresses ne saturent pas le port
	outsidePerIP      = 50       // et par adresse : plusieurs machines peuvent partager la même box
	outsideBody       = 64 << 10 // demande d'une machine qui n'a pas encore d'accès
	outsideFailures   = 20       // demandes refusées, par adresse et par failWindow
	outsideTracked    = 50000    // adresses suivies en même temps
)

// OutsideSettings est l'adresse publique par laquelle les machines extérieures joignent ce port.
type OutsideSettings struct {
	Name string `json:"name"`
	Port int    `json:"port"` // celui ouvert sur le pare-feu, qui mène au port 8444 du serveur
}

func (o *OutsideSettings) url() string {
	return "https://" + net.JoinHostPort(o.Name, strconv.Itoa(o.Port))
}

type outsidePort struct {
	mu       sync.Mutex
	srv      *http.Server
	addr     net.Addr
	failures tally
}

type outsideKey struct{}

// fromOutside dit si la demande est arrivée par le port des machines extérieures.
func fromOutside(r *http.Request) bool { return r.Context().Value(outsideKey{}) != nil }

func (s *Server) outsideRoutes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /agent/v1/enroll", reply(s.outsideLimit(s.agentEnroll)))
	mux.HandleFunc("POST /agent/v1/relink", reply(s.outsideLimit(s.agentRelink)))
	mux.HandleFunc("GET /agent/v1/download/{platform}/{code}", s.codeDownload)
	mux.HandleFunc("GET /agent/v1/download/{platform}", func(w http.ResponseWriter, r *http.Request) {
		if _, err := s.authAgent(r); err != nil {
			http.NotFound(w, r)
			return
		}
		s.agentDownload(w, r)
	})
	s.agentRoutes(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		// Aucun proxy n'est prévu devant ce port : X-Forwarded-For n'y est jamais cru.
		mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), outsideKey{}, true)))
	})
}

// outsideLimit protège les demandes ouvertes à tous. Un agent déjà relié ne passe jamais par ici : les essais d'un
// inconnu ne peuvent donc pas le bloquer, même derrière la même box.
func (s *Server) outsideLimit(h handler) handler {
	return func(w http.ResponseWriter, r *http.Request) (any, error) {
		key := limitKey(r)
		if !s.outside.failures.take(key) {
			return nil, httpError{429, "trop d'essais : réessayez dans 15 minutes"}
		}
		r.Body = http.MaxBytesReader(w, r.Body, outsideBody)
		out, err := h(w, r)
		if err == nil {
			s.outside.failures.refund(key)
		}
		return out, err
	}
}

// downloadCode accompagne une commande d'ajout. Il ne donne que l'agent : contrairement au code d'enrôlement, il peut
// circuler avant que la machine ait vérifié le serveur.
func downloadCode(tokenHash string) string { return hashToken("download:" + tokenHash)[:32] }

func (s *Server) codeDownload(w http.ResponseWriter, r *http.Request) {
	key := limitKey(r)
	if !s.outside.failures.take(key) {
		http.NotFound(w, r)
		return
	}
	db, code := s.store.View(), r.PathValue("code")
	if !slices.ContainsFunc(slices.Concat(db.Tokens, db.serverCA().Relink), func(t Token) bool {
		return time.Now().Before(t.ExpiresAt) && downloadCode(t.Hash) == code
	}) {
		http.NotFound(w, r)
		return
	}
	s.outside.failures.refund(key)
	s.agentDownload(w, r)
}

// openOutside ouvre le port s'il ne l'est pas déjà.
func (s *Server) openOutside() (opened bool, err error) {
	p := &s.outside
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.srv != nil {
		return false, nil
	}
	ln, err := net.Listen("tcp", s.outsideListen)
	if err != nil {
		return false, err
	}
	p.addr = ln.Addr()
	p.srv = &http.Server{Handler: s.outsideRoutes(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			s.port.arrived(h, "agents")
			o := s.store.View().Outside
			if o == nil {
				return nil, net.ErrClosed
			}
			return s.tls.outsideCert(o.Name)
		}},
		ErrorLog: log.New(io.Discard, "", 0), // les robots qui parcourent Internet rempliraient le journal
	}
	p.srv.Protocols = new(http.Protocols)
	p.srv.Protocols.SetHTTP1(true)
	srv := p.srv
	go func() {
		if err := srv.ServeTLS(newCappedListener(ln, outsideConns, outsidePerIP), "", ""); !errors.Is(err, http.ErrServerClosed) {
			log.Printf("port des machines extérieures : %v", err)
			s.closeOutside()
		}
	}()
	return true, nil
}

func (s *Server) closeOutside() {
	p := &s.outside
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.srv != nil {
		p.srv.Close()
		p.srv, p.addr = nil, nil
	}
}

func (s *Server) outsideOpen() bool {
	s.outside.mu.Lock()
	defer s.outside.mu.Unlock()
	return s.outside.srv != nil
}

// ---- Limites ----

// tally compte les demandes refusées par adresse, sur une durée fixe et pour un nombre limité d'adresses.
type tally struct {
	mu    sync.Mutex
	since time.Time
	n     map[string]int
}

// take compte la demande avant de la traiter, pour qu'une rafale ne passe pas.
func (t *tally) take(key string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.n == nil || time.Since(t.since) > failWindow {
		t.n, t.since = map[string]int{}, time.Now()
	}
	if t.n[key] >= outsideFailures || t.n[key] == 0 && len(t.n) >= outsideTracked {
		return false
	}
	t.n[key]++
	return true
}

func (t *tally) refund(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.n[key]--; t.n[key] <= 0 {
		delete(t.n, key)
	}
}

// cappedListener ferme aussitôt les connexions en trop : elles ne privent pas le port principal de ses ressources.
type cappedListener struct {
	net.Listener
	max, perIP int

	mu    sync.Mutex
	total int
	n     map[string]int
}

func newCappedListener(ln net.Listener, max, perIP int) *cappedListener {
	return &cappedListener{Listener: ln, max: max, perIP: perIP, n: map[string]int{}}
}

func (l *cappedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
		key := groupIP(host)
		l.mu.Lock()
		ok := l.total < l.max && l.n[key] < l.perIP
		if ok {
			l.total++
			l.n[key]++
		}
		l.mu.Unlock()
		if !ok {
			c.Close()
			continue
		}
		return &cappedConn{Conn: c, done: sync.OnceFunc(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.total--
			if l.n[key]--; l.n[key] == 0 {
				delete(l.n, key)
			}
		})}, nil
	}
}

type cappedConn struct {
	net.Conn
	done func()
}

func (c *cappedConn) Close() error {
	defer c.done()
	return c.Conn.Close()
}

// ---- Réglage dans l'interface ----

type outsideView struct {
	Name     string   `json:"name"`
	Port     int      `json:"port"`
	URL      string   `json:"url"`
	Open     bool     `json:"open"`     // le serveur écoute
	Status   string   `json:"status"`   // vu de la machine : open | direct | closed | unknown
	HostPort int      `json:"hostPort"` // port de la machine, vers lequel la box redirige
	Machines []string `json:"machines"` // reliées par cette adresse
}

func (s *Server) outsideViewOf(db *DB) *outsideView {
	o := db.Outside
	if o == nil {
		return nil
	}
	status, host := s.portView(o)
	return &outsideView{o.Name, o.Port, o.url(), s.outsideOpen(), status, host, db.outsideAgents()}
}

func (db *DB) outsideAgents() []string {
	out := []string{}
	for _, a := range db.Agents {
		if a.Outside {
			out = append(out, a.Name)
		}
	}
	slices.Sort(out)
	return out
}

func (s *Server) outsideSave(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Name  string
		Port  int
		Force bool
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	names, err := pki.CleanDomains([]string{in.Name})
	if err != nil {
		return nil, err
	}
	o := &OutsideSettings{Name: names[0], Port: in.Port}
	if strings.HasPrefix(o.Name, "*.") {
		return nil, bad("indiquez un nom complet, comme agents.exemple.fr")
	}
	if o.Port < 1 || o.Port > 65535 {
		return nil, bad("le port doit être compris entre 1 et 65535")
	}
	// Avec tls_cert, le certificat vient de l'utilisateur : les agents le refuseraient s'il ne couvre pas ce nom.
	if !s.tls.internal() {
		c, err := s.tls.get(nil)
		if err != nil {
			return nil, err
		}
		leaf, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			return nil, err
		}
		if leaf.VerifyHostname(o.Name) != nil {
			return nil, bad("votre certificat (tls_cert) ne couvre pas %s", o.Name)
		}
	}
	db := s.store.View()
	if !in.Force {
		out := map[string]any{}
		if list := unknownNames(r.Context(), names); len(list) > 0 {
			out["unknown"] = list
		}
		if list := db.outsideAgents(); db.Outside != nil && *db.Outside != *o && len(list) > 0 {
			out["machines"] = list
		}
		if len(out) > 0 {
			return out, nil
		}
	}
	opened, err := s.openOutside()
	if err != nil {
		return nil, bad("le port 8444 ne s'ouvre pas : %v", err)
	}
	if err := s.store.Update(func(d *DB) error { d.Outside = o; return nil }); err != nil {
		if opened {
			s.closeOutside()
		}
		return nil, err
	}
	s.eventBy(r, "warn", "Port des machines extérieures réglé sur %s par %s", o.url(), s.who(r))
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second) // la page affiche aussitôt ce qu'il reste à faire
	defer cancel()
	s.checkPort(ctx, time.Now())
	return map[string]any{"url": o.url()}, nil
}

func (s *Server) outsideDelete(_ http.ResponseWriter, r *http.Request) (any, error) {
	if s.store.View().Outside == nil {
		return nil, nil
	}
	if err := s.store.Update(func(d *DB) error { d.Outside = nil; return nil }); err != nil {
		return nil, err
	}
	s.closeOutside()
	s.eventBy(r, "warn", "Port des machines extérieures fermé par %s", s.who(r))
	return nil, nil
}
