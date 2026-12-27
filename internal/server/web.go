package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"certmanager/internal/pki"
)

// WebSettings donne à l'interface un vrai nom et un certificat géré ici, sans proxy devant le serveur.
// Le certificat interne reste celui des agents, qui ne font confiance qu'à lui.
type WebSettings struct {
	Name   string `json:"name"`
	CertID string `json:"certId"`
	Port   int    `json:"port"` // celui que les visiteurs utilisent
}

func (w *WebSettings) url() string {
	if w.Port == 443 {
		return "https://" + w.Name
	}
	return "https://" + net.JoinHostPort(w.Name, strconv.Itoa(w.Port))
}

// ---- Choix du certificat ----

type webTLS struct {
	mu      sync.Mutex
	version string
	cert    *tls.Certificate // nil si cette version est illisible
}

// load garde la version courante déchiffrée : elle change toute seule à chaque renouvellement.
func (w *webTLS) load(st *Store, c *Certificate) *tls.Certificate {
	v := c.Current()
	if v == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.version == v.ID {
		return w.cert
	}
	cert, err := v.tls(st)
	if err != nil {
		log.Printf("certificat %s illisible, l'interface garde le certificat interne : %v", c.Name, err)
	}
	w.version, w.cert = v.ID, cert
	return cert
}

func (v *Version) tls(st *Store) (*tls.Certificate, error) {
	p, err := st.Unseal(v.KeyEnc, "key:"+v.ID)
	if err != nil {
		return nil, err
	}
	c, err := tls.X509KeyPair([]byte(v.LeafPEM+v.ChainPEM), []byte(p))
	return &c, err
}

// agentName dit si des agents peuvent joindre ce serveur par ce nom.
func (s *Server) agentName(name string) bool {
	u, err := url.Parse(s.cfg.PublicURL)
	return slices.ContainsFunc(s.cfg.Hostnames, func(h string) bool { return strings.EqualFold(h, name) }) ||
		err == nil && strings.EqualFold(u.Hostname(), name)
}

// certFor choisit le certificat présenté. Les agents n'acceptent que l'autorité interne : si l'interface porte le même
// nom que celui qu'ils utilisent, on les reconnaît à ce qu'ils n'annoncent aucun protocole (ALPN), alors que tous les
// navigateurs le font. Au moindre doute, c'est le certificat interne qui part.
func (s *Server) certFor(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.port.arrived(h, "main")
	db := s.store.View()
	if w := db.Web; w != nil && strings.EqualFold(h.ServerName, w.Name) && (len(h.SupportedProtos) > 0 || !s.agentName(w.Name)) {
		if c := db.Certificates[w.CertID]; c != nil {
			if cert := s.web.load(s.store, c); cert != nil {
				return cert, nil
			}
		}
	}
	return s.tls.get(h)
}

// interfaceURL est l'adresse à donner à une personne ; publicURL, celle des agents.
func (s *Server) interfaceURL() string {
	db := s.store.View()
	if db.Web != nil {
		if c := db.Certificates[db.Web.CertID]; c != nil && c.Current() != nil {
			return db.Web.url()
		}
	}
	return s.publicURL()
}

// ---- De http:// vers https:// ----

// plainListener reconnaît une demande http:// arrivée sur le port HTTPS et la renvoie vers https://.
type plainListener struct {
	net.Listener
	to func(host string) string
}

func (l plainListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &plainConn{Conn: c, to: l.to}, nil
}

type plainConn struct {
	net.Conn
	to   func(string) string
	seen bool
}

// Read regarde le premier octet, pendant la poignée de main TLS et avec son délai. En TLS, c'est toujours 0x16.
func (c *plainConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.seen || n == 0 {
		return n, err
	}
	c.seen = true
	if p[0] == 0x16 {
		return n, err
	}
	c.redirect(io.MultiReader(bytes.NewReader(bytes.Clone(p[:n])), c.Conn))
	return 0, io.EOF
}

var hostHeader = regexp.MustCompile(`^[A-Za-z0-9._:\[\]-]{1,260}$`)

func (c *plainConn) redirect(in io.Reader) {
	r, err := http.ReadRequest(bufio.NewReader(io.LimitReader(in, 16<<10)))
	if err != nil {
		return
	}
	code, head, text := 400, "", "Utilisez https:// pour joindre Certmanager.\n"
	// Une demande qui envoie des données n'est pas rejouée : elles viennent de circuler en clair.
	if (r.Method == "GET" || r.Method == "HEAD") && hostHeader.MatchString(r.Host) {
		code = http.StatusTemporaryRedirect
		head = "Location: " + c.to(r.Host) + r.URL.RequestURI() + "\r\n"
	}
	if r.Method == "HEAD" {
		text = ""
	}
	fmt.Fprintf(c.Conn, "HTTP/1.1 %d %s\r\n%sContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s",
		code, http.StatusText(code), head, len(text), text)
}

// secureURL garde l'adresse demandée. Sans port, la demande est venue du port 80 : seul le nom de l'interface dit où aller.
func (s *Server) secureURL(host string) string {
	if w := s.store.View().Web; w != nil && strings.EqualFold(host, w.Name) {
		return w.url()
	}
	return "https://" + host
}

// ---- Contrôle du DNS ----

var lookupHost = net.DefaultResolver.LookupHost

// unknownNames renvoie les noms que le DNS ne connaît pas. Une panne du DNS ne dit rien d'un nom : il n'est pas signalé.
func unknownNames(ctx context.Context, names []string) []string {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	bad := make([]bool, len(names))
	slots := make(chan struct{}, 10)
	var wg sync.WaitGroup
	for i, n := range names {
		if strings.HasPrefix(n, "*.") || net.ParseIP(n) != nil {
			continue
		}
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			if strings.Contains(n, ".") {
				n += "." // sans essayer d'y ajouter le domaine local
			}
			_, err := lookupHost(ctx, n)
			var e *net.DNSError
			bad[i] = errors.As(err, &e) && e.IsNotFound
		})
	}
	wg.Wait()
	var out []string
	for i, n := range names {
		if bad[i] {
			out = append(out, n)
		}
	}
	return out
}

// ---- Réglage dans l'interface ----

type webView struct {
	Name   string `json:"name"`
	Port   int    `json:"port"`
	CertID string `json:"certId"`
	URL    string `json:"url"`
	Ready  bool   `json:"ready"` // le certificat a été délivré
}

func webViewOf(db *DB) *webView {
	w := db.Web
	if w == nil {
		return nil
	}
	c := db.Certificates[w.CertID]
	return &webView{w.Name, w.Port, w.CertID, w.url(), c != nil && c.Current() != nil}
}

func (s *Server) webSave(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Name, CertID, Issuer string
		Port                 int
		Force                bool
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	names, err := pki.CleanDomains([]string{in.Name})
	if err != nil {
		return nil, err
	}
	name := names[0]
	if strings.HasPrefix(name, "*.") || net.ParseIP(name) != nil {
		return nil, bad("indiquez un nom complet, comme certmanager.exemple.fr")
	}
	if in.Port < 1 || in.Port > 65535 {
		return nil, bad("le port doit être compris entre 1 et 65535")
	}
	db := s.store.View()
	issue := in.CertID == ""
	if issue {
		if err := s.canIssue(in.Issuer, names); err != nil {
			return nil, err
		}
	}
	if issue && testSource(db, in.Issuer) {
		return nil, errTestSource
	}
	if !issue {
		if err := usable(db, db.Certificates[in.CertID], name); err != nil {
			return nil, err
		}
	}
	if !in.Force {
		if list := unknownNames(r.Context(), names); len(list) > 0 {
			return map[string]any{"unknown": list}, nil
		}
	}
	if issue {
		c, err := (&certInput{Name: s.siteCertName(db, name, "Certmanager"), Domains: names}).toCert("issuer")
		if err != nil {
			return nil, err
		}
		c.Issuer, c.AutoRenew = in.Issuer, true
		if err := s.createCert(c); err != nil {
			return nil, err
		}
		in.CertID = c.ID
	}
	w := &WebSettings{Name: name, CertID: in.CertID, Port: in.Port}
	if err := s.store.Update(func(d *DB) error {
		if !issue {
			if err := usable(d, d.Certificates[in.CertID], name); err != nil {
				return err
			}
		}
		d.Web = w
		return nil
	}); err != nil {
		return nil, err
	}
	s.eventBy(r, "warn", "Adresse de l'interface réglée sur %s par %s", w.url(), s.who(r))
	if issue {
		s.startIssue(in.CertID)
	}
	return map[string]any{"url": w.url()}, nil
}

func (s *Server) webDelete(_ http.ResponseWriter, r *http.Request) (any, error) {
	if s.store.View().Web == nil {
		return nil, nil
	}
	if err := s.store.Update(func(d *DB) error { d.Web = nil; return nil }); err != nil {
		return nil, err
	}
	s.eventBy(r, "warn", "Adresse de l'interface retirée par %s", s.who(r))
	return nil, nil
}
