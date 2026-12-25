package server

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"certmanager/internal/discover"
	"certmanager/internal/pki"
	"certmanager/internal/proto"
)

const (
	maxScanAddrs = 4096 // adresses × ports
	maxScanPorts = 10
	scanWorkers  = 64
	scanTimeout  = 10 * time.Minute
	networkEvery = 24 * time.Hour
	maxScanNotes = 20
)

// foundCert est un certificat vu sur une machine ou sur le réseau, géré ici ou non.
type foundCert struct {
	Fingerprint string        `json:"fingerprint"`
	Name        string        `json:"name"`
	Domains     []string      `json:"domains"`
	IssuerCN    string        `json:"issuerCn"`
	SelfSigned  bool          `json:"selfSigned"`
	NotBefore   time.Time     `json:"notBefore"`
	NotAfter    time.Time     `json:"notAfter"`
	Places      []proto.Place `json:"places"`
	Own         bool          `json:"own"` // certificat de Certmanager lui-même, renouvelé par le serveur
}

type discoveryReport struct {
	At      time.Time   `json:"at"`
	Request int         `json:"request"`
	Certs   []foundCert `json:"certs"`
	Notes   []string    `json:"notes"`

	Sites     []foundSite     `json:"sites,omitempty"`
	SiteNotes []string        `json:"siteNotes,omitempty"`
	Certbot   []proto.Certbot `json:"certbot,omitempty"`
}

type networkTargets struct {
	Targets []string `json:"targets"`
	Ports   []int    `json:"ports"`
}

type discoveryData struct {
	Requests map[string]int              `json:"requests"` // demandes « Analyser maintenant », par agent
	Agents   map[string]*discoveryReport `json:"agents"`
	Network  *discoveryReport            `json:"network"`
	Scan     *networkTargets             `json:"scan"`
	Alerted  map[string]foundAlert       `json:"alerted"` // certificats non gérés déjà signalés
}

// discoveryStore a sa propre table et son propre verrou : ces listes peuvent être longues.
type discoveryStore struct {
	mu      sync.Mutex
	conn    *sql.DB
	rows    rowSet
	data    discoveryData
	running bool // analyse du réseau en cours
}

const discoAgent = "agent:" // préfixe des lignes qui portent le rapport d'un agent

func (d *discoveryData) rows() (rowSet, error) {
	out := rowSet{}
	errs := []error{out.put("discovery", "requests", d.Requests)}
	if d.Network != nil {
		errs = append(errs, out.put("discovery", "network", d.Network))
	}
	if d.Scan != nil {
		errs = append(errs, out.put("discovery", "scan", d.Scan))
	}
	if len(d.Alerted) > 0 {
		errs = append(errs, out.put("discovery", "alerted", d.Alerted))
	}
	for id, r := range d.Agents {
		errs = append(errs, out.put("discovery", discoAgent+id, r))
	}
	return out, errors.Join(errs...)
}

func (d *discoveryData) load(rows rowSet) error {
	d.Requests, d.Agents = map[string]int{}, map[string]*discoveryReport{}
	var errs []error
	for k, v := range rows {
		var dest any
		switch id, agent := strings.CutPrefix(k.id, discoAgent); {
		case agent:
			r := &discoveryReport{}
			d.Agents[id], dest = r, r
		case k.id == "requests":
			dest = &d.Requests
		case k.id == "network":
			dest = &d.Network
		case k.id == "scan":
			dest = &d.Scan
		case k.id == "alerted":
			dest = &d.Alerted
		default:
			continue
		}
		errs = append(errs, json.Unmarshal([]byte(v), dest))
	}
	if d.Requests == nil {
		d.Requests = map[string]int{}
	}
	return errors.Join(errs...)
}

func openDiscovery(conn *sql.DB) *discoveryStore {
	d := &discoveryStore{conn: conn}
	err := inTx(conn, func(tx *sql.Tx) (err error) {
		d.rows, err = loadRows(tx, "discovery")
		return err
	})
	if err == nil {
		err = d.data.load(d.rows)
	}
	if err != nil {
		// Tout se retrouve en relançant l'analyse : cela ne doit pas empêcher le démarrage.
		log.Printf("Inventaire SSL Discovery illisible, il repart de zéro : %v", err)
		d.data = discoveryData{}
		d.data.load(nil)
	}
	return d
}

func (d *discoveryStore) update(fn func(*discoveryData)) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	fn(&d.data)
	rows, err := d.data.rows()
	if err != nil {
		return err
	}
	if err := inTx(d.conn, func(tx *sql.Tx) error { return saveRows(tx, d.rows, rows) }); err != nil {
		return err
	}
	d.rows = rows
	return nil
}

// request est le numéro attendu dans le prochain rapport de cet agent ; il vaut au moins 1.
func (d *discoveryStore) request(agent string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return 1 + d.data.Requests[agent]
}

func clip(s string, n int) string {
	if len(s) > n {
		s = s[:n]
	}
	return strings.ToValidUTF8(s, "")
}

func describe(der []byte, places []proto.Place) (foundCert, error) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return foundCert{}, err
	}
	f := foundCert{Fingerprint: pki.SHA256(c), Domains: []string{}, IssuerCN: c.Issuer.CommonName, NotBefore: c.NotBefore, NotAfter: c.NotAfter,
		SelfSigned: string(c.RawIssuer) == string(c.RawSubject)}
	for _, n := range sans(c) {
		if n = clip(n, 253); len(f.Domains) < 100 && !slices.Contains(f.Domains, n) {
			f.Domains = append(f.Domains, n)
		}
	}
	if f.IssuerCN == "" {
		f.IssuerCN = c.Issuer.String()
	}
	f.IssuerCN = clip(f.IssuerCN, 200)
	switch {
	case c.Subject.CommonName != "":
		f.Name = clip(c.Subject.CommonName, 200)
	case len(f.Domains) > 0:
		f.Name = f.Domains[0]
	default:
		f.Name = "Sans nom"
	}
	for _, p := range places[:min(len(places), proto.MaxPlaces)] {
		f.Places = append(f.Places, proto.Place{Kind: clip(p.Kind, 10), Where: clip(p.Where, 500), Detail: clip(p.Detail, 100)})
	}
	return f, nil
}

// describe reconnaît aussi les certificats du serveur à leur signature : il en a un par port, refait à chaque démarrage.
func (s *Server) describe(der []byte, places []proto.Place) (foundCert, error) {
	f, err := describe(der, places)
	if err == nil {
		f.Own = s.tls.signed(der)
	}
	return f, err
}

func (s *Server) agentDiscovery(a *Agent, r *http.Request) (any, error) {
	var in proto.Discovery
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	rep := &discoveryReport{At: time.Now().UTC(), Request: in.Request}
	for _, x := range in.Certs[:min(len(in.Certs), proto.MaxFound)] {
		if f, err := s.describe(x.DER, x.Places); err == nil {
			rep.Certs = append(rep.Certs, f)
		}
	}
	for _, n := range in.Notes[:min(len(in.Notes), maxScanNotes)] {
		rep.Notes = append(rep.Notes, clip(n, 1000))
	}
	rep.addSites(&in)
	return nil, s.disco.update(func(d *discoveryData) {
		if s.store.View().Agents[a.ID] != nil { // retiré entre-temps
			d.Agents[a.ID] = rep
		}
	})
}

// canDiscover dit si l'agent est assez récent (1.2.0).
func canDiscover(version string) bool { return atLeast(version, 1, 2) }

func atLeast(version string, major, minor int) bool {
	var a, b int
	fmt.Sscanf(version, "%d.%d", &a, &b)
	return a > major || a == major && b >= minor
}

// ---- Interface ----

type foundView struct {
	foundCert
	CertID   string `json:"certId"`
	Outdated bool   `json:"outdated"` // ancienne version d'un certificat géré ici
}

type sourceView struct {
	Agent     string      `json:"agent"` // vide pour le réseau
	At        *time.Time  `json:"at"`
	Pending   bool        `json:"pending"`
	Supported bool        `json:"supported"`
	Certs     []foundView `json:"certs"`
	Notes     []string    `json:"notes"`

	Sites     []siteView      `json:"sites,omitempty"`
	SiteNotes []string        `json:"siteNotes,omitempty"`
	Certbot   []proto.Certbot `json:"certbot,omitempty"`
}

func (s *Server) discoveryView(db *DB) map[string]any {
	type ref struct {
		id  string
		old bool
	}
	known := map[string]ref{}
	for _, c := range db.Certificates {
		for i, v := range c.Versions {
			known[v.Fingerprint] = ref{c.ID, i < len(c.Versions)-1}
		}
	}
	view := func(r *discoveryReport) sourceView {
		out := sourceView{Supported: true, Certs: []foundView{}}
		if r == nil {
			return out
		}
		out.At, out.Notes = &r.At, r.Notes
		for _, f := range r.Certs {
			k := known[f.Fingerprint]
			out.Certs = append(out.Certs, foundView{f, k.id, k.old})
		}
		return out
	}
	s.disco.mu.Lock()
	defer s.disco.mu.Unlock()
	agents := []sourceView{}
	for id, a := range db.Agents {
		r := s.disco.data.Agents[id]
		v := view(r)
		v.Agent, v.Supported = id, canDiscover(a.Version)
		if r != nil {
			v.Sites, v.SiteNotes, v.Certbot = sitesView(db, id, r), r.SiteNotes, r.Certbot
		}
		// Une machine éteinte ne doit pas laisser l'analyse « en cours » indéfiniment.
		v.Pending = v.Supported && time.Since(a.LastSeen) < onlineFor && (r == nil || r.Request != 1+s.disco.data.Requests[id])
		agents = append(agents, v)
	}
	net := view(s.disco.data.Network)
	net.Pending = s.disco.running
	return map[string]any{"agents": agents, "network": net, "scan": s.disco.data.Scan}
}

// discoveryRun relance l'analyse partout : agents, puis adresses du réseau si elles sont réglées.
func (s *Server) discoveryRun(http.ResponseWriter, *http.Request) (any, error) {
	db := s.store.View()
	if err := s.disco.update(func(d *discoveryData) {
		for id, a := range db.Agents {
			if canDiscover(a.Version) {
				d.Requests[id]++
			}
		}
	}); err != nil {
		return nil, err
	}
	s.startNetworkScan()
	return nil, nil
}

func (s *Server) discoveryNetwork(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct{ Targets, Ports string }
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	sep := func(c rune) bool { return strings.ContainsRune(" \t\r\n,;", c) }
	scan := &networkTargets{Targets: strings.FieldsFunc(in.Targets, sep)}
	for _, p := range strings.FieldsFunc(in.Ports, sep) {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return nil, bad("port invalide : %q", clip(p, 20))
		}
		if !slices.Contains(scan.Ports, n) {
			scan.Ports = append(scan.Ports, n)
		}
	}
	if len(scan.Ports) == 0 {
		scan.Ports = []int{443}
	}
	if len(scan.Ports) > maxScanPorts {
		return nil, bad("indiquez %d ports au plus", maxScanPorts)
	}
	if _, err := expand(scan); err != nil {
		return nil, err
	}
	s.disco.mu.Lock()
	busy := s.disco.running
	s.disco.mu.Unlock()
	if busy {
		return nil, bad("une analyse du réseau est en cours : réessayez quand elle sera terminée")
	}
	if err := s.disco.update(func(d *discoveryData) {
		d.Scan = scan
		if len(scan.Targets) == 0 {
			d.Scan, d.Network = nil, nil
		}
	}); err != nil {
		return nil, err
	}
	if len(scan.Targets) == 0 {
		s.eventBy(r, "info", "Analyse du réseau désactivée par %s", s.who(r))
		return nil, nil
	}
	s.eventBy(r, "info", "Analyse du réseau réglée par %s : %s", s.who(r), clip(strings.Join(scan.Targets, ", "), 300))
	s.startNetworkScan()
	return nil, nil
}

// ---- Analyse du réseau ----

type scanAddr struct {
	host, port string
	named      bool // écrite telle quelle, et non issue d'une plage
}

// expand transforme noms, adresses et plages en une liste d'adresses à interroger.
func expand(t *networkTargets) ([]scanAddr, error) {
	var out []scanAddr
	seen := map[string]bool{}
	add := func(host string, ports []int, named bool) error {
		for _, p := range ports {
			port := strconv.Itoa(p)
			if k := net.JoinHostPort(host, port); !seen[k] {
				seen[k] = true
				out = append(out, scanAddr{host, port, named})
			}
		}
		if len(out) > maxScanAddrs {
			return bad("trop d'adresses : %d au plus (adresses × ports). Découpez la plage", maxScanAddrs)
		}
		return nil
	}
	for _, x := range t.Targets {
		x = strings.TrimPrefix(strings.TrimPrefix(x, "https://"), "http://")
		if p, err := netip.ParsePrefix(x); err == nil {
			p = p.Masked()
			for a := p.Addr(); p.Contains(a); a = a.Next() {
				// Adresses de réseau et de diffusion : aucune machine n'y répond.
				if a.Is4() && p.Bits() < 31 && (a == p.Addr() || !p.Contains(a.Next())) {
					continue
				}
				if err := add(a.String(), t.Ports, false); err != nil {
					return nil, err
				}
			}
			continue
		}
		x, _, _ = strings.Cut(x, "/")
		host, ports := strings.Trim(x, "[]"), t.Ports
		if _, err := netip.ParseAddr(host); err != nil {
			if h, p, err := net.SplitHostPort(x); err == nil {
				n, err := strconv.Atoi(p)
				if err != nil || n < 1 || n > 65535 {
					return nil, bad("port invalide dans %q", clip(x, 100))
				}
				host, ports = h, []int{n}
			}
			d, err := pki.CleanDomains([]string{host})
			if err != nil || strings.HasPrefix(d[0], "*") {
				return nil, bad("adresse invalide : %q. Exemples : 192.168.1.0/24, 192.168.1.10, www.exemple.fr:8443", clip(x, 100))
			}
			host = d[0]
		}
		if err := add(host, ports, true); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// startNetworkScan lance l'analyse en arrière-plan ; une seule à la fois.
func (s *Server) startNetworkScan() {
	s.disco.mu.Lock()
	scan := s.disco.data.Scan
	if scan == nil || s.disco.running {
		s.disco.mu.Unlock()
		return
	}
	s.disco.running = true
	s.disco.mu.Unlock()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		ctx, cancel := context.WithTimeout(s.ctx, scanTimeout)
		defer cancel()
		rep := s.scanNetwork(ctx, scan)
		if s.ctx.Err() == nil { // à l'arrêt du serveur, on garde le résultat précédent
			if err := s.disco.update(func(d *discoveryData) { d.Network = rep }); err != nil {
				log.Printf("analyse du réseau non enregistrée : %v", err)
			}
		}
		s.disco.mu.Lock()
		s.disco.running = false
		s.disco.mu.Unlock()
	}()
}

func (s *Server) scanNetwork(ctx context.Context, scan *networkTargets) *discoveryReport {
	rep := &discoveryReport{}
	addrs, err := expand(scan)
	if err != nil {
		rep.Notes = append(rep.Notes, err.Error())
	}
	// Chaque réponse garde sa place : l'ordre affiché ne dépend pas de la vitesse des machines.
	ders, fails := make([][]byte, len(addrs)), make([]error, len(addrs))
	next := make(chan int)
	var wg sync.WaitGroup
	for range min(scanWorkers, len(addrs)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				a := addrs[i]
				name := a.host
				if net.ParseIP(name) != nil {
					name = ""
				}
				ders[i], fails[i] = discover.Leaf(ctx, net.JoinHostPort(a.host, a.port), name)
			}
		}()
	}
	for i := range addrs {
		next <- i
	}
	close(next)
	wg.Wait()

	index := map[string]int{}
	hidden := 0
	for i, a := range addrs {
		where := net.JoinHostPort(a.host, a.port)
		if fails[i] != nil {
			if a.named {
				rep.Notes = append(rep.Notes, where+" : "+failText(fails[i]))
			}
			continue
		}
		p := proto.Place{Kind: "port", Where: where}
		f, err := s.describe(ders[i], []proto.Place{p})
		if err != nil {
			continue
		}
		if j, ok := index[f.Fingerprint]; ok {
			if len(rep.Certs[j].Places) < 500 {
				rep.Certs[j].Places = append(rep.Certs[j].Places, p)
			}
		} else if len(rep.Certs) < 2*proto.MaxFound {
			index[f.Fingerprint] = len(rep.Certs)
			rep.Certs = append(rep.Certs, f)
		} else {
			hidden++
		}
	}
	if n := len(rep.Notes); n > maxScanNotes {
		rep.Notes = append(rep.Notes[:maxScanNotes], fmt.Sprintf("et %d autres adresses sans certificat", n-maxScanNotes))
	}
	if hidden > 0 {
		rep.Notes = append(rep.Notes, "Trop de certificats : la liste est incomplète.")
	}
	if ctx.Err() != nil {
		rep.Notes = append(rep.Notes, "Analyse interrompue car trop longue : la liste est incomplète.")
	}
	rep.At = time.Now().UTC()
	return rep
}

func failText(err error) string {
	var dns *net.DNSError
	var ne net.Error
	switch {
	case errors.As(err, &dns):
		return "nom introuvable"
	case errors.Is(err, discover.ErrNoCert):
		return err.Error()
	case errors.As(err, &ne) && ne.Timeout(), errors.Is(err, context.DeadlineExceeded):
		return "aucune réponse"
	case strings.Contains(err.Error(), "refused"):
		return "connexion refusée"
	}
	return "ce service ne présente pas de certificat"
}

// networkDue relance l'analyse du réseau une fois par jour.
func (s *Server) networkDue(now time.Time) bool {
	s.disco.mu.Lock()
	defer s.disco.mu.Unlock()
	d := s.disco.data
	return d.Scan != nil && (d.Network == nil || now.Sub(d.Network.At) > networkEvery)
}
