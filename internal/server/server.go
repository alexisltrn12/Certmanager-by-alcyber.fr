// Package server est le serveur central : inventaire, renouvellement, alertes et API.
package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"certmanager/internal/pki"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	keepVersions  = 5
	keepEvents    = 1000
	offlineAfter  = time.Hour
	onlineFor     = 5 * time.Minute
	issueTimeout  = 10 * time.Minute
	enrollTTL     = time.Hour
	initialPwFile = "initial-password.txt"

	// Compte local. Le mot de passe de départ est tiré au hasard (voir New) ; rien n'est accessible avant de l'avoir changé.
	adminLogin = "admin"
	oldStartPw = "certmanager" // celui des versions antérieures à la 2.0
	localAdmin = "l'administrateur local"
)

type Server struct {
	cfg        *Config
	store      *Store
	disco      *discoveryStore
	issuersMu  sync.RWMutex
	issuers    map[string]Issuer
	challenges sync.Map // chemin http-01 -> réponse
	inflight   sync.Map // certificats en cours d'émission
	notifyCh   chan alert
	audit      *os.File
	auth       *auth
	tls        *tlsManager
	web        webTLS
	outside    outsidePort
	port       portCheck
	caOp       sync.Mutex // un seul remplacement de l'autorité à la fois
	caFiles    sync.Mutex // une sauvegarde ne lit pas ses fichiers pendant leur écriture
	caNextTry  time.Time
	update     *updateCheck
	updateOp   sync.Mutex // une seule demande de mise à jour à la fois
	mcpSchemas *mcp.SchemaCache
	siem       *siemState
	backup     *backupRunner
	wg         sync.WaitGroup
	ctx        context.Context

	outsideListen string // remplacé dans les tests
}

func New(cfg *Config) (*Server, error) {
	st, err := OpenStore(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, store: st, disco: openDiscovery(st.conn), issuers: map[string]Issuer{}, notifyCh: make(chan alert, 100),
		auth: newAuth(), update: newUpdateCheck(), mcpSchemas: mcp.NewSchemaCache(),
		siem: &siemState{wake: make(chan struct{}, 1)}, backup: &backupRunner{jobs: make(chan backupJob, 1)}, ctx: context.Background(), outsideListen: outsideAddr}
	if s.audit, err = os.OpenFile(filepath.Join(cfg.DataDir, "audit.log"), os.O_APPEND|os.O_CREATE|os.O_RDWR, 0o600); err != nil {
		return nil, err
	}
	for _, c := range cfg.Issuers {
		is, err := s.newIssuer(c)
		if err != nil {
			return nil, fmt.Errorf("source %q : %w", c.Name, err)
		}
		s.issuers[c.Name] = is
	}
	for _, m := range st.View().Issuers {
		if s.issuers[m.Name] != nil {
			return nil, fmt.Errorf("la source %q existe à la fois dans server.json et dans l'interface : renommez celle de server.json", m.Name)
		}
		if s.issuers[m.Name], err = s.buildManaged(m); err != nil {
			return nil, fmt.Errorf("source %q : %w", m.Name, err)
		}
	}
	for _, a := range st.View().Authorities {
		if s.issuers[a.Name] != nil {
			return nil, fmt.Errorf("la source %q existe à la fois dans server.json et dans l'interface : renommez celle de server.json", a.Name)
		}
		if s.issuers[a.Name], err = s.buildAuthority(a); err != nil {
			return nil, fmt.Errorf("source %q : %w", a.Name, err)
		}
	}
	if s.tls, err = s.newTLSManager(cfg); err != nil {
		return nil, err
	}
	// Avant la 2.0, le mot de passe de départ était le même partout : s'il est encore en place, il est remplacé.
	if db := st.View(); db.AdminHash == "" || db.MustChange && checkPassword(db.AdminHash, oldStartPw) {
		// Mot de passe de départ tiré au hasard, écrit dans un fichier lisible par le seul
		// propriétaire : il n'est jamais connu d'avance. Il reste à changer à la première connexion.
		pw := newSecret()[:20]
		if err := st.Update(func(d *DB) error { d.AdminHash, d.MustChange = hashPassword(pw), true; return nil }); err != nil {
			return nil, err
		}
		path := filepath.Join(s.cfg.DataDir, initialPwFile)
		if err := WriteFileAtomic(path, []byte(pw+"\n"), 0o600); err != nil {
			return nil, err
		}
		log.Printf("Mot de passe de départ du compte « %s » écrit dans %s", adminLogin, path)
	}
	return s, nil
}

// ResetPassword crée un mot de passe administrateur et l'écrit dans le dossier de données.
// Il est aléatoire : un serveur déjà en service ne doit pas revenir au mot de passe de départ, connu de tous.
func (s *Server) ResetPassword() error {
	pw := newSecret()[:20]
	if err := s.store.Update(func(d *DB) error { d.AdminHash, d.MustChange = hashPassword(pw), false; return nil }); err != nil {
		return err
	}
	path := filepath.Join(s.cfg.DataDir, initialPwFile)
	if err := WriteFileAtomic(path, []byte(pw+"\n"), 0o600); err != nil {
		return err
	}
	log.Printf("Mot de passe du compte « %s » écrit dans %s", adminLogin, path)
	return nil
}

// Close libère la base. À n'appeler que si Run ne l'a pas été.
func (s *Server) Close() error { return s.store.Close() }

func (s *Server) Run(ctx context.Context) error {
	defer s.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s.ctx = ctx
	if !s.cfg.Trial {
		s.wg.Add(8)
		go func() { defer s.wg.Done(); s.notifier(ctx) }()
		go func() { defer s.wg.Done(); s.scheduler(ctx) }()
		go func() { defer s.wg.Done(); s.watchAccounts(ctx) }()
		go func() { defer s.wg.Done(); s.siemRun(ctx) }()
		go func() { defer s.wg.Done(); s.backupRun(ctx) }()
		go func() { defer s.wg.Done(); s.watchUpdate(ctx) }()
		go func() { defer s.wg.Done(); s.watchZones(ctx) }()
		go func() { defer s.wg.Done(); s.watchPort(ctx) }()
	}

	if s.cfg.CheckUpdates {
		s.wg.Add(1)
		go func() { defer s.wg.Done(); s.update.run(ctx) }()
	}

	errc := make(chan error, 3)
	main := &http.Server{Addr: s.cfg.Listen, Handler: s.routes(), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 90 * time.Second,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: s.certFor}}
	servers := []*http.Server{main}
	ports := []string{s.cfg.Listen}
	if s.cfg.WebListen != "" {
		ports = append(ports, s.cfg.WebListen)
	}
	for _, p := range ports {
		go func() {
			ln, err := net.Listen("tcp", p)
			if err == nil {
				err = main.ServeTLS(plainListener{ln, s.secureURL}, "", "")
			}
			errc <- err
		}()
	}
	if s.cfg.HTTP01Listen != "" {
		h := &http.Server{Addr: s.cfg.HTTP01Listen, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 10 * time.Second,
			WriteTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if v, ok := s.challenges.Load(r.URL.Path); ok {
					w.Write([]byte(v.(string)))
					return
				}
				if web := s.store.View().Web; web != nil && strings.EqualFold(r.Host, web.Name) && (r.Method == "GET" || r.Method == "HEAD") {
					http.Redirect(w, r, web.url()+r.URL.RequestURI(), http.StatusTemporaryRedirect)
					return
				}
				http.NotFound(w, r)
			})}
		servers = append(servers, h)
		go func() { errc <- h.ListenAndServe() }()
	}
	if s.store.View().Outside != nil && !s.cfg.Trial { // en échec, le reste du serveur doit fonctionner
		if _, err := s.openOutside(); err != nil {
			s.event("error", "Port des machines extérieures non ouvert : %v", err)
		}
	}
	log.Printf("Interface disponible sur %s", s.interfaceURL())
	if s.store.View().MustChange {
		log.Printf("Première connexion : identifiant « %s ». Le mot de passe de départ est dans le fichier %s du dossier de données. Changez-le tout de suite.", adminLogin, initialPwFile)
	}
	var err error
	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	cancel()
	s.closeOutside()
	sctx, c2 := context.WithTimeout(context.Background(), 10*time.Second)
	defer c2()
	for _, h := range servers {
		h.Shutdown(sctx)
	}
	s.wg.Wait()
	return err
}

func (s *Server) publicURL() string {
	if s.cfg.PublicURL != "" {
		return strings.TrimRight(s.cfg.PublicURL, "/")
	}
	_, port, _ := net.SplitHostPort(s.cfg.Listen)
	return "https://" + net.JoinHostPort(s.cfg.Hostnames[0], port)
}

// ---- Journal et alertes ----

func (s *Server) event(level, format string, a ...any) { s.eventBy(nil, level, format, a...) }

// eventBy note aussi, pour audit.log et le SIEM, le compte et l'adresse d'où vient la demande.
func (s *Server) eventBy(r *http.Request, level, format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	e := Event{At: time.Now().UTC(), Level: level, Message: msg}
	log.Printf("[%s] %s", level, msg)
	line, _ := json.Marshal(s.newAuditLine(r, e, format, a))
	if _, err := s.audit.Write(append(line, '\n')); err != nil {
		log.Printf("audit.log : %v", err)
	}
	s.siem.signal()
	if err := s.store.Update(func(d *DB) error {
		d.Events = append(d.Events, e)
		if n := len(d.Events); n > keepEvents {
			d.Events = d.Events[n-keepEvents:]
		}
		return nil
	}); err != nil {
		log.Printf("journal : %v", err)
	}
	if level == "error" {
		s.queue(eventAlert(format, a))
	}
}

// success journalise une bonne nouvelle, et l'envoie par e-mail si c'est demandé.
func (s *Server) success(r *http.Request, format string, a ...any) {
	s.eventBy(r, "info", format, a...)
	if s.mailOn() {
		s.queue(eventAlert(format, a))
	}
}

// queue prépare un envoi, sauf si ce sujet n'est pas demandé.
func (s *Server) queue(a alert) {
	if s.cfg.Trial || !s.wants(a.topic) {
		return
	}
	select {
	case s.notifyCh <- a:
	default:
		log.Print("file d'alertes pleine, alerte non envoyée")
	}
}

func (s *Server) notifier(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case m := <-s.notifyCh:
			if err := s.notify(m); err != nil {
				// Niveau « warn » : un envoi en échec ne doit pas s'alerter lui-même.
				s.event("warn", "Alerte non envoyée : %v", err)
			}
		}
	}
}

func (s *Server) alertsConfigured() bool {
	return s.cfg.Alerts.WebhookURL != "" || s.mailOn()
}

func (s *Server) notify(n alert) error {
	a := s.cfg.Alerts
	var errs []error
	if a.WebhookURL != "" && !goodNews(n.topic) {
		b, _ := json.Marshal(map[string]string{"text": "Certificats : " + n.msg})
		cli := &http.Client{Timeout: 15 * time.Second}
		resp, err := cli.Post(a.WebhookURL, "application/json", bytes.NewReader(b))
		if err != nil {
			errs = append(errs, errors.New("webhook injoignable")) // l'URL peut contenir un secret
		} else {
			resp.Body.Close()
			if resp.StatusCode >= 300 {
				errs = append(errs, fmt.Errorf("le webhook a répondu %d", resp.StatusCode))
			}
		}
	}
	m, pass, err := s.mailConf()
	if err == nil && m != nil {
		err = s.sendMail(m, pass, s.store.View().MailTexts, n)
	}
	if err != nil {
		errs = append(errs, fmt.Errorf("e-mail : %w", err))
	}
	return errors.Join(errs...)
}

// ---- Renouvellement ----

func (s *Server) scheduler(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		s.tick(time.Now())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) tick(now time.Time) {
	db := s.store.View()
	for id, c := range db.Certificates {
		v := c.Current()
		// Un certificat révoqué sans demander de remplaçant n'est plus renouvelé.
		if c.automatic() && !now.Before(c.NextTry) && (v == nil || v.revoked() || now.After(c.RenewAt())) {
			s.startIssue(id)
		}
		s.checkExpiry(c, now)
	}
	s.checkFound(db, now)
	s.tickServerCA(now)
	s.checkAuthorities(db, now)
	if s.networkDue(now) {
		s.startNetworkScan()
	}
	for _, a := range db.Agents {
		if off := now.Sub(a.LastSeen) > offlineAfter; off && !a.OfflineAlert && !a.Suspended {
			s.store.Update(func(d *DB) error {
				if x := d.Agents[a.ID]; x != nil {
					x.OfflineAlert = true
				}
				return nil
			})
			s.event("error", "Le serveur %s ne répond plus depuis plus d'une heure", a.Name)
		}
	}
}

func (s *Server) checkExpiry(c *Certificate, now time.Time) {
	v := c.Current()
	if v == nil || (c.Source == "issuer" && c.AutoRenew && c.LastError == "") {
		return
	}
	left := v.NotAfter.Sub(now)
	// Pas de rappel avant la moitié de la validité : 30 jours, c'est trop tôt pour un certificat de 45 jours.
	hit := reached(left, v.NotAfter.Sub(v.NotBefore)/2, s.alertDays())
	if hit == 0 || hit == c.AlertedDays {
		return
	}
	s.store.Update(func(d *DB) error {
		if x := d.Certificates[c.ID]; x != nil {
			x.AlertedDays = hit
		}
		return nil
	})
	day, n := v.NotAfter.Format("02/01/2006"), int(left.Hours()/24)
	switch {
	case left <= 0:
		s.event("error", "Le certificat %s a expiré le %s", c.Name, day)
	case n < 1:
		s.event("error", "Le certificat %s expire le %s (moins de %d jour restant)", c.Name, day, 1)
	case n == 1:
		s.event("error", "Le certificat %s expire le %s (%d jour restant)", c.Name, day, n)
	default:
		s.event("error", "Le certificat %s expire le %s (%d jours restants)", c.Name, day, n)
	}
}

// startIssue lance l'émission en arrière-plan ; un seul essai à la fois par certificat.
func (s *Server) startIssue(id string) bool {
	if _, busy := s.inflight.LoadOrStore(id, true); busy {
		return false
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer s.inflight.Delete(id)
		c := s.store.View().Certificates[id]
		if c == nil {
			return
		}
		ctx, cancel := context.WithTimeout(s.ctx, issueTimeout)
		defer cancel()
		err := s.issue(ctx, c)
		if err == nil || s.ctx.Err() != nil {
			return
		}
		var next time.Time
		found, again := false, true
		s.store.Update(func(d *DB) error {
			if x := d.Certificates[id]; x != nil {
				x.LastError = err.Error()
				x.Failures++
				// 1 h, 2 h, 4 h… jusqu'à 24 h : respecte les quotas des autorités.
				x.NextTry = time.Now().UTC().Add(min(time.Hour<<min(x.Failures-1, 5), 24*time.Hour))
				next, found = x.NextTry, true
				if !x.automatic() {
					x.NextTry, again = time.Time{}, false
				}
			}
			return nil
		})
		if !found { // supprimé pendant la demande
			return
		}
		if !again {
			s.event("error", "Échec de l'émission de %s : %v. Aucun autre essai n'est prévu : relancez la demande", c.Name, err)
			return
		}
		s.event("error", "Échec de l'émission de %s : %v. Prochain essai le %s", c.Name, err, next.Local().Format("02/01 à 15:04"))
	}()
	return true
}

func (s *Server) issue(ctx context.Context, c *Certificate) error {
	is := s.issuer(c.Issuer)
	if is == nil {
		return fmt.Errorf("la source %q n'existe plus", c.Issuer)
	}
	key, err := pki.NewKey(c.KeyType)
	if err != nil {
		return err
	}
	csr, err := pki.NewCSR(key, c.Domains, c.Org, c.Country)
	if err != nil {
		return err
	}
	certs, err := is.Issue(ctx, key, csr, c.Domains)
	if err != nil {
		return err
	}
	return s.addVersion(nil, c.ID, certs, key, c.Domains)
}

// addVersion contrôle le certificat puis en fait la version courante :
// les agents l'installeront à leur prochain passage. r est nil pour une émission automatique.
func (s *Server) addVersion(r *http.Request, id string, certs []*x509.Certificate, key crypto.Signer, must []string) error {
	m, err := pki.Assemble(certs, key)
	if err != nil {
		return err
	}
	if time.Now().After(m.Leaf.NotAfter) {
		return fmt.Errorf("ce certificat a expiré le %s", m.Leaf.NotAfter.Format("02/01/2006"))
	}
	if err := pki.Covers(m.Leaf, must); err != nil {
		return err
	}
	kp, err := pki.KeyPEM(key)
	if err != nil {
		return err
	}
	v := Version{ID: newID(), CreatedAt: time.Now().UTC(), LeafPEM: pki.CertPEM(m.Leaf), ChainPEM: pki.CertPEM(m.Chain...),
		Fingerprint: pki.SHA256(m.Leaf), Thumbprint: pki.SHA1(m.Leaf), NotBefore: m.Leaf.NotBefore, NotAfter: m.Leaf.NotAfter,
		IssuerCN: m.Leaf.Issuer.CommonName, SANs: sans(m.Leaf)}
	if v.IssuerCN == "" {
		v.IssuerCN = m.Leaf.Issuer.String()
	}
	v.KeyEnc = s.store.Seal(kp, "key:"+v.ID)
	name, count := "", 0
	err = s.store.Update(func(d *DB) error {
		c := d.Certificates[id]
		if c == nil {
			return errNotFound
		}
		if cur := c.Current(); cur != nil && cur.Fingerprint == v.Fingerprint {
			return errors.New("ce certificat est déjà la version en service")
		}
		c.Versions = append(c.Versions, v)
		if n := len(c.Versions); n > keepVersions {
			c.Versions = c.Versions[n-keepVersions:]
		}
		c.Domains = v.SANs
		if len(must) > 0 {
			c.Domains = must
		}
		c.LastError, c.Failures, c.NextTry, c.AlertedDays, c.Replace = "", 0, time.Time{}, 0, false
		c.PendingKey, c.PendingCSR = "", ""
		for _, dep := range d.Deployments {
			if dep.CertID == id {
				dep.Status, dep.Message = "pending", ""
				count++
			}
		}
		name = c.Name
		return nil
	})
	if err == nil {
		s.success(r, "Nouvelle version de %s, valable jusqu'au %s (%d déploiement(s) à faire)", name, v.NotAfter.Format("02/01/2006"), count)
	}
	return err
}

func sans(c *x509.Certificate) []string {
	out := slices.Clone(c.DNSNames)
	for _, ip := range c.IPAddresses {
		out = append(out, ip.String())
	}
	if len(out) == 0 && c.Subject.CommonName != "" {
		out = []string{c.Subject.CommonName}
	}
	return out
}

// ---- Certificat du serveur lui-même ----

type tlsManager struct {
	cfg    *Config
	mu     sync.Mutex
	ca     *localCA
	extra  []*x509.Certificate // pendant un remplacement : signature croisée et ancienne autorité
	cert   *tls.Certificate
	loaded time.Time

	outside     *tls.Certificate
	outsideName string
}

func (s *Server) newTLSManager(cfg *Config) (*tlsManager, error) {
	t := &tlsManager{cfg: cfg}
	if cfg.TLSCert == "" {
		if err := s.resumeServerCA(); err != nil {
			return nil, err
		}
		crt, key := cfg.serverCAFiles()
		ca, err := s.newLocalCA(IssuerConfig{Name: serverCAName, Days: serverCADays, CACert: crt, CAKey: key})
		if err != nil {
			return nil, err
		}
		if err := s.matchServerCA(ca.cert); err != nil {
			return nil, err
		}
		t.use(ca, s.store.View().serverCA())
	}
	_, err := t.get(nil)
	return t, err
}

const (
	serverCAName = "Certmanager - connexion des agents"
	serverCADays = 90
)

func (c *Config) serverCAFiles() (crt, key string) {
	return filepath.Join(c.DataDir, "server-ca.crt"), filepath.Join(c.DataDir, "server-ca.key")
}

// use met une autorité en service ; nil garde l'actuelle et relit seulement ce qui l'accompagne.
func (t *tlsManager) use(ca *localCA, st ServerCAState) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if ca != nil {
		t.ca = ca
	}
	t.cert, t.outside, t.extra = nil, nil, nil
	for _, p := range []string{st.Cross, st.Previous} {
		if c := onePEM(p); c != nil {
			t.extra = append(t.extra, c)
		}
	}
}

// extend remplace l'autorité par la même, d'une autre durée : le certificat présenté reste valable.
func (t *tlsManager) extend(cert *x509.Certificate) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ca = &localCA{cert, t.ca.key, t.ca.days}
	if t.cert != nil {
		c := *t.cert
		c.Certificate = [][]byte{c.Leaf.Raw, cert.Raw}
		t.cert = &c
	}
	t.outside = nil
}

// authority est nil quand un certificat fourni par l'utilisateur est utilisé.
func (t *tlsManager) authority() *localCA {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.ca
}

// signed dit si l'autorité interne, ou celle qu'elle remplace, a signé ce certificat.
func (t *tlsManager) signed(der []byte) bool {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.ca != nil && slices.ContainsFunc(append([]*x509.Certificate{t.ca.cert}, t.extra...), func(ca *x509.Certificate) bool {
		return c.CheckSignatureFrom(ca) == nil
	})
}

func (t *tlsManager) internal() bool { return t.authority() != nil }

// caFingerprint est vide quand un certificat fourni par l'utilisateur est utilisé.
func (t *tlsManager) caFingerprint() string {
	if ca := t.authority(); ca != nil {
		return pki.SHA256(ca.cert)
	}
	return ""
}

func (t *tlsManager) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ca == nil {
		if t.cert == nil || time.Since(t.loaded) > time.Minute {
			c, err := tls.LoadX509KeyPair(t.cfg.TLSCert, t.cfg.TLSKey)
			if err != nil {
				if t.cert != nil {
					log.Printf("certificat du serveur illisible, l'ancien reste en service : %v", err)
					t.loaded = time.Now()
					return t.cert, nil
				}
				return nil, err
			}
			t.cert, t.loaded = &c, time.Now()
		}
		return t.cert, nil
	}
	if stale(t.cert) {
		c, err := t.sign(append(slices.Clone(t.cfg.Hostnames), "localhost", "127.0.0.1"))
		if err != nil {
			return nil, err
		}
		t.cert = c
	}
	return t.cert, nil
}

// outsideCert ne contient que le nom public : les noms et adresses internes ne sont pas montrés à l'extérieur.
func (t *tlsManager) outsideCert(name string) (*tls.Certificate, error) {
	if !t.internal() {
		return t.get(nil)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if stale(t.outside) || t.outsideName != name {
		c, err := t.sign([]string{name})
		if err != nil {
			return nil, err
		}
		t.outside, t.outsideName = c, name
	}
	return t.outside, nil
}

func stale(c *tls.Certificate) bool {
	return c == nil || time.Until(c.Leaf.NotAfter) < 30*24*time.Hour
}

// sign s'appelle avec t.mu verrouillé.
func (t *tlsManager) sign(names []string) (*tls.Certificate, error) {
	key, err := pki.NewKey("ecdsa")
	if err != nil {
		return nil, err
	}
	leaf, err := pki.Sign(t.ca.cert, t.ca.key, key.Public(), names, t.ca.days)
	if err != nil {
		return nil, err
	}
	// La signature croisée d'abord : c'est la première que les programmes essaient. L'ancienne autorité, en dernier,
	// sert aux commandes d'ajout préparées avant la bascule, qui contiennent son empreinte.
	chain := [][]byte{leaf.Raw}
	if len(t.extra) > 0 {
		chain = append(chain, t.extra[0].Raw)
	}
	chain = append(chain, t.ca.cert.Raw)
	for _, c := range t.extra[min(1, len(t.extra)):] {
		chain = append(chain, c.Raw)
	}
	return &tls.Certificate{Certificate: chain, PrivateKey: key, Leaf: leaf}, nil
}
