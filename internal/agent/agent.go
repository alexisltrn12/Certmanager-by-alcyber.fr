// Package agent installe les certificats sur un serveur et rend compte du résultat.
package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"certmanager/internal/pki"
	"certmanager/internal/proto"
	"certmanager/internal/service"
)

// Hook est une action définie sur la machine elle-même. Le serveur central ne
// peut qu'en citer le nom : il ne peut pas envoyer de commande.
type Hook struct {
	Test   []string `json:"test,omitempty"`
	Reload []string `json:"reload"`
}

type Config struct {
	Server       string          `json:"server"`
	AgentID      string          `json:"agent_id"`
	Secret       string          `json:"secret"`
	CAPEM        string          `json:"ca_pem,omitempty"`
	IntervalSec  int             `json:"interval_seconds"`
	AllowedPaths []string        `json:"allowed_paths"`
	P12Password  string          `json:"p12_password"`
	Hooks        map[string]Hook `json:"hooks"`

	// Dossiers à analyser en plus pour l'onglet SSL Discovery, en lecture seule.
	DiscoveryPaths []string `json:"discovery_paths,omitempty"`

	dir         string
	bin         string // programme du service ; vide si l'agent ne doit pas se mettre à jour
	scanRequest int
	nextScan    time.Time
	unsaved     *machineState        // machine.json, tant qu'il ne peut pas être écrit
	tls         *tls.ConnectionState // dernière connexion au serveur
}

func DefaultDir() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("ProgramData"), "CertAgent")
	}
	return "/etc/certagent"
}

func defaultPaths() []string {
	if runtime.GOOS == "windows" {
		return []string{filepath.Join(DefaultDir(), "certs"), `C:\nginx\conf`, `C:\Apache24\conf`}
	}
	return []string{"/etc/certagent/certs", "/etc/ssl", "/etc/pki/tls", "/etc/nginx", "/etc/apache2", "/etc/httpd", "/etc/haproxy", "/etc/tomcat"}
}

func Load(dir string) (*Config, error) {
	b, err := os.ReadFile(filepath.Join(dir, "agent.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("agent non enrôlé : lancez d'abord « certagent enroll »")
	}
	if err != nil {
		return nil, err
	}
	c := &Config{dir: dir}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(c); err != nil {
		return nil, fmt.Errorf("agent.json : %w", err)
	}
	if c.IntervalSec < 5 {
		c.IntervalSec = 60
	}
	return c, nil
}

func saveJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(path, append(b, '\n'), 0o600)
}

func (c *Config) httpClient() (*http.Client, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.CAPEM != "" {
		tc.RootCAs = x509.NewCertPool()
		if !tc.RootCAs.AppendCertsFromPEM([]byte(c.CAPEM)) {
			return nil, errors.New("agent.json : ca_pem illisible")
		}
	}
	// Pas de NextProtos ni de HTTP/2 : le serveur reconnaît les agents à cette absence (certFor, dans web.go).
	return &http.Client{Timeout: 60 * time.Second,
		Transport:     &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: tc, IdleConnTimeout: 30 * time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirection refusée") }}, nil
}

// apiError est un refus expliqué par le serveur.
type apiError struct {
	code int
	msg  string
}

func (e *apiError) Error() string { return e.msg }

// identify joint l'accès de l'agent à une demande destinée à son serveur.
func (c *Config) identify(req *http.Request) {
	if c.AgentID == "" {
		return
	}
	req.Header.Set("Authorization", "Bearer "+c.AgentID+"."+c.Secret)
	if st := c.machine(); st.Ticket != "" {
		req.Header.Set(proto.TicketHeader, st.Ticket)
	}
}

func call(ctx context.Context, cli *http.Client, c *Config, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Server+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	c.identify(req)
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	c.tls = resp.TLS
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != 200 {
		var e struct{ Error string }
		if json.Unmarshal(b, &e) == nil && e.Error != "" {
			return &apiError{resp.StatusCode, e.Error}
		}
		return fmt.Errorf("le serveur a répondu %s", resp.Status)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(b, out)
}

// fetchCA récupère l'autorité du serveur et exige l'empreinte donnée à l'enrôlement.
func fetchCA(server, want string) (string, error) {
	want = strings.ToLower(strings.ReplaceAll(want, ":", ""))
	u, err := url.Parse(server)
	if err != nil {
		return "", err
	}
	addr := u.Host
	if u.Port() == "" {
		addr = net.JoinHostPort(u.Hostname(), "443")
	}
	found := ""
	// La vérification standard est remplacée par celle, plus stricte, de l'empreinte.
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 15 * time.Second}, "tcp", addr, &tls.Config{
		ServerName: u.Hostname(), InsecureSkipVerify: true, MinVersion: tls.VersionTLS12,
		VerifyConnection: func(cs tls.ConnectionState) error {
			for _, c := range cs.PeerCertificates {
				if s := sha256.Sum256(c.Raw); hex.EncodeToString(s[:]) != want || !c.IsCA {
					continue
				}
				// L'empreinte peut être celle de l'ancienne autorité, si le serveur vient d'en changer : elle a signé la nouvelle.
				if err := verifyPeer(cs.PeerCertificates, []*x509.Certificate{c}, u.Hostname()); err != nil {
					return err
				}
				found = pki.CertPEM(c)
				return nil
			}
			return errors.New("l'empreinte ne correspond pas : ce n'est pas le serveur attendu")
		}})
	if err != nil {
		return "", err
	}
	conn.Close()
	return found, nil
}

// revoked renvoie nil si le serveur de cet agent, reconnu par son autorité, dit lui-même que son accès n'existe plus.
// Dans le doute, l'enrôlement en place est gardé.
func revoked(dir string) error {
	c, err := Load(dir)
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		err = c.Check(ctx)
	}
	var e *apiError
	switch {
	case err == nil:
		return fmt.Errorf("cet agent est déjà enrôlé, et %s l'accepte : rien n'a été changé. Pour le relier de nouveau, retirez d'abord cette machine "+
			"dans « Serveurs », ou ajoutez --force après « enroll »", c.Server)
	case errors.As(err, &e) && e.code == http.StatusUnauthorized:
		return nil
	}
	return fmt.Errorf("cet agent est déjà enrôlé (%s), et son serveur n'a pas confirmé l'avoir retiré : rien n'a été changé (%w). "+
		"Pour le remplacer quand même, ajoutez --force après « enroll »", filepath.Join(dir, "agent.json"), err)
}

func Enroll(dir, server, token, name, fingerprint string, force bool) error {
	server = strings.TrimRight(server, "/")
	if !strings.HasPrefix(server, "https://") {
		return errors.New("--server doit commencer par https://")
	}
	path := filepath.Join(dir, "agent.json")
	if _, err := os.Stat(path); err == nil && !force && !readMachine(dir).Blocked { // une copie n'a rien à perdre
		if err := revoked(dir); err != nil {
			return err
		}
		fmt.Println("Cette machine avait été retirée de Certmanager : elle est reliée de nouveau.")
	}
	c := &Config{Server: server, IntervalSec: 60, AllowedPaths: defaultPaths(), Hooks: map[string]Hook{}, dir: dir}
	if old, err := Load(dir); err == nil { // garde les réglages locaux
		c.AllowedPaths, c.Hooks, c.P12Password, c.IntervalSec, c.DiscoveryPaths = old.AllowedPaths, old.Hooks, old.P12Password, old.IntervalSec, old.DiscoveryPaths
	}
	if c.P12Password == "" {
		b := make([]byte, 18)
		rand.Read(b)
		c.P12Password = base64.RawURLEncoding.EncodeToString(b)
	}
	if fingerprint != "" {
		var err error
		if c.CAPEM, err = fetchCA(server, fingerprint); err != nil {
			return err
		}
	}
	if name == "" {
		h, err := os.Hostname()
		if err != nil {
			return err
		}
		name = h
	}
	if err := os.MkdirAll(filepath.Join(dir, "certs"), 0o700); err != nil {
		return err
	}
	if err := service.ProtectDir(dir); err != nil {
		return err
	}
	cli, err := c.httpClient()
	if err != nil {
		return err
	}
	var resp proto.EnrollResponse
	if err := call(context.Background(), cli, c, "POST", "/agent/v1/enroll", proto.EnrollRequest{Token: token, Name: name,
		OS: runtime.GOOS, Arch: runtime.GOARCH, Version: proto.AgentVersion, Machine: thisMachine()}, &resp); err != nil {
		return err
	}
	c.AgentID, c.Secret = resp.AgentID, resp.Secret
	os.Remove(filepath.Join(dir, "state.json"))
	os.Remove(machinePath(dir))
	if err := saveJSON(path, c); err != nil {
		return err
	}
	fmt.Printf("Serveur %q enrôlé. Réglages : %s\n", name, path)
	return nil
}

// Move change l'adresse par laquelle cet agent joint son serveur, une fois sûr que la nouvelle mène au même serveur : il doit
// présenter une autorité déjà reconnue et accepter l'accès actuel. À lancer service arrêté, pour que le ticket ne change pas entre-temps.
func Move(dir, server string) error {
	c, err := Load(dir)
	if err != nil {
		return err
	}
	server = strings.TrimRight(server, "/")
	if u, err := url.Parse(server); err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" {
		return errors.New("--server doit être une adresse comme https://agents.exemple.fr:8444")
	}
	c.Server = server
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := c.Check(ctx); err != nil {
		return fmt.Errorf("cette machine garde son adresse actuelle, la nouvelle ne fonctionne pas : %w", err)
	}
	if err := saveJSON(filepath.Join(dir, "agent.json"), c); err != nil {
		return err
	}
	fmt.Printf("Cette machine joint maintenant Certmanager par %s\n", server)
	return nil
}

// Allow ajoute des dossiers à ceux où l'agent peut écrire. Seule la machine elle-même peut le faire, jamais le serveur.
func Allow(dir string, paths []string) error {
	c, err := Load(dir)
	if err != nil {
		return err
	}
	var added []string
	for _, p := range paths {
		p = filepath.Clean(p)
		if !filepath.IsAbs(p) {
			return fmt.Errorf("%s : indiquez le chemin complet du dossier", p)
		}
		st, err := os.Stat(p)
		if err != nil {
			return err
		}
		if !st.IsDir() {
			return fmt.Errorf("%s n'est pas un dossier", p)
		}
		if real, err := filepath.EvalSymlinks(p); err != nil || real == filepath.Dir(real) {
			return errors.New("autoriser toute la machine n'est pas possible : indiquez un dossier précis")
		}
		if !slices.Contains(c.AllowedPaths, p) {
			c.AllowedPaths, added = append(c.AllowedPaths, p), append(added, p)
		}
	}
	if len(added) == 0 {
		fmt.Println("Ces dossiers étaient déjà autorisés.")
		return nil
	}
	if err := saveJSON(filepath.Join(dir, "agent.json"), c); err != nil {
		return err
	}
	fmt.Printf("L'agent peut maintenant écrire dans : %s\n", strings.Join(added, ", "))
	return nil
}

// ---- Boucle principale ----

type applied struct {
	VersionID  string       `json:"versionId"`
	Generation int          `json:"generation"`
	At         time.Time    `json:"at"`
	Report     proto.Report `json:"report"`
	Sent       bool         `json:"sent"`
	Hold       bool         `json:"hold,omitempty"`    // première gestion d'un site refusée : pas de nouvel essai sans accord
	OldGone    bool         `json:"oldGone,omitempty"` // l'ancien certificat du site a été supprimé de la machine
}

const retryAfter = time.Hour

// EnableUpdates autorise l'agent à remplacer bin, le programme du service.
func (c *Config) EnableUpdates(bin string) { c.bin = bin }

func (c *Config) Run(ctx context.Context, once bool) error {
	cli, err := c.httpClient()
	if err != nil {
		return err
	}
	log.Printf("Agent %s démarré, serveur %s", proto.AgentVersion, c.Server)
	if err := c.recoverSite(ctx); err != nil {
		log.Printf("Changement interrompu par un arrêt : retour à l'ancienne configuration incomplet : %v", err)
	}
	started := time.Now()
	for {
		ca := c.CAPEM
		err := c.pass(ctx, cli)
		if c.CAPEM != ca {
			next, e := c.httpClient()
			if err = errors.Join(err, e); e == nil {
				cli = next
			}
		}
		if once {
			return err
		}
		if errors.Is(err, ErrRestart) {
			return ErrRestart
		}
		if err != nil && ctx.Err() == nil {
			log.Printf("Synchronisation impossible : %v", err)
		}
		if err := c.trialOver(started); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Duration(c.IntervalSec) * time.Second):
		}
	}
}

func (c *Config) pass(ctx context.Context, cli *http.Client) error {
	var hooks []string
	for n := range c.Hooks {
		hooks = append(hooks, n)
	}
	slices.Sort(hooks)
	statePath := filepath.Join(c.dir, "state.json")
	state := map[string]applied{}
	if b, err := os.ReadFile(statePath); err == nil {
		if json.Unmarshal(b, &state) != nil {
			state = map[string]applied{} // état illisible : on réinstalle
		}
	}
	var gone []string
	for id, st := range state {
		if st.OldGone {
			gone = append(gone, id)
		}
	}
	var sync proto.SyncResponse
	err := call(ctx, cli, c, "POST", "/agent/v1/sync", proto.SyncRequest{Version: proto.AgentVersion, Hooks: hooks, UpdateFailure: c.updateStatus(), Target: c.target(), OldGone: gone, CAs: c.trusted(), Machine: c.identity()}, &sync)
	c.synced(err)
	if err != nil {
		return err
	}
	c.confirmUpdate()
	var errs []error
	if err := c.trust(sync.Trust); err != nil {
		errs = append(errs, fmt.Errorf("autorité du serveur : %w", err))
	}
	keep := map[string]applied{}
	for _, d := range sync.Deployments {
		st, known := state[d.ID]
		same := known && st.VersionID == d.VersionID && st.Generation == d.Generation
		if !same && d.Params["undo"] != "" {
			msg, err := c.undoSite(ctx, d)
			rep := proto.Report{VersionID: d.VersionID, Generation: d.Generation, OK: err == nil, Message: msg}
			if err != nil {
				rep.Message = err.Error()
			}
			log.Printf("Retour à l'ancien certificat de %s : %s", d.Params["site_name"], rep.Message)
			st = applied{VersionID: d.VersionID, Generation: d.Generation, At: time.Now(), Report: rep}
			c.nextScan = time.Time{}
		} else if !same || (!st.Report.OK && !st.Hold && time.Since(st.At) > retryAfter) {
			var b proto.Bundle
			if err := call(ctx, cli, c, "GET", "/agent/v1/deployments/"+url.PathEscape(d.ID)+"/bundle", nil, &b); err != nil {
				errs = append(errs, err)
				if known {
					keep[d.ID] = st
				}
				continue
			}
			first := firstTime(d.Params)
			msg, err := c.apply(ctx, d, &b)
			rep := proto.Report{VersionID: b.VersionID, Generation: d.Generation, OK: err == nil, Message: msg}
			if err != nil {
				rep.Message = err.Error()
				log.Printf("Échec pour %s (%s) : %v", b.Name, d.Kind, err)
			} else {
				log.Printf("%s installé (%s) : %s", b.Name, d.Kind, msg)
			}
			st = applied{VersionID: b.VersionID, Generation: d.Generation, At: time.Now(), Report: rep, Hold: first && err != nil}
			if first {
				c.nextScan = time.Time{} // la liste des sites a changé
			}
		}
		if !st.Sent {
			if err := call(ctx, cli, c, "POST", "/agent/v1/deployments/"+url.PathEscape(d.ID)+"/report", st.Report, nil); err != nil {
				errs = append(errs, err) // renvoyé au prochain passage
			} else {
				st.Sent = true
			}
		}
		if d.Params["site_id"] != "" { // annoncé au prochain passage
			_, err := oldPair(d.Params)
			st.OldGone = err != nil
		}
		keep[d.ID] = st
		// Enregistré à chaque étape : un arrêt brutal ne fait rien réinstaller.
		if err := saveJSON(statePath, mergeState(state, keep)); err != nil {
			errs = append(errs, err)
		}
	}
	if err := saveJSON(statePath, keep); err != nil {
		errs = append(errs, err)
	}
	// En dernier : l'analyse ne retarde jamais une installation.
	if err := c.discovery(ctx, cli, sync.Discover); err != nil {
		errs = append(errs, fmt.Errorf("SSL Discovery : %w", err))
	}
	if err := c.update(ctx, cli, sync.Update); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func mergeState(old, cur map[string]applied) map[string]applied {
	out := map[string]applied{}
	for k, v := range old {
		out[k] = v
	}
	for k, v := range cur {
		out[k] = v
	}
	return out
}

func (c *Config) apply(ctx context.Context, d proto.Deployment, b *proto.Bundle) (string, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Minute)
	defer cancel()
	certs, err := pki.ParseCerts([]byte(b.LeafPEM + b.ChainPEM))
	if err != nil {
		return "", err
	}
	key, err := pki.ParseKey([]byte(b.KeyPEM))
	if err != nil {
		return "", err
	}
	m, err := pki.Assemble(certs, key)
	if err != nil {
		return "", err
	}
	switch d.Kind {
	case "nginx", "apache", "haproxy", "files":
		return c.applyFiles(ctx, d, b, m)
	case "iis", "rdp", "winstore":
		return c.applyWindows(ctx, d, b, m)
	}
	return "", fmt.Errorf("type %q non géré par cette version de l'agent (%s) : mettez l'agent à jour", d.Kind, proto.AgentVersion)
}

// verifyTLS se connecte au service et compare le certificat réellement servi.
func verifyTLS(ctx context.Context, addr, want, name string) error {
	if err := localTarget(ctx, addr); err != nil {
		return err
	}
	return verifyWithin(ctx, addr, want, name, 12)
}

// localTarget n'autorise « Contrôle » que vers la machine de l'agent : boucle locale, une adresse
// de ses interfaces, ou un nom qui n'y mène que. Cela évite de se servir de l'agent pour sonder le
// réseau interne, tout en acceptant un service qui n'écoute que sur l'adresse réseau de la machine.
func localTarget(ctx context.Context, addr string) error {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else if strings.EqualFold(host, "localhost") {
		return nil
	} else {
		found, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return fmt.Errorf("le contrôle est limité à la machine elle-même : %s n'y mène pas", addr)
		}
		for _, a := range found {
			ips = append(ips, a.IP)
		}
	}
	local, err := net.InterfaceAddrs()
	if err != nil {
		return err
	}
	mine := map[string]bool{}
	for _, a := range local {
		if n, ok := a.(*net.IPNet); ok {
			mine[n.IP.String()] = true
		}
	}
	for _, ip := range ips {
		if !ip.IsLoopback() && !mine[ip.String()] {
			return fmt.Errorf("le contrôle est limité à la machine elle-même : %s n'y mène pas", addr)
		}
	}
	if len(ips) == 0 {
		return fmt.Errorf("le contrôle est limité à la machine elle-même : %s n'y mène pas", addr)
	}
	return nil
}

// verifyWithin abandonne après refusals connexions refusées de suite. Un simple rechargement n'en provoque
// aucune : pour un site déjà en service, mieux vaut revenir en arrière tout de suite.
func verifyWithin(ctx context.Context, addr, want, name string, refusals int) error {
	if strings.HasPrefix(name, "*.") {
		name = "x" + name[1:]
	}
	if net.ParseIP(name) != nil {
		name = ""
	}
	want = strings.ToLower(want)
	// Pendant un rechargement, l'ancien processus peut encore répondre :
	// on exige plusieurs réponses correctes de suite.
	var last error
	good, refused := 0, 0
	for range 12 {
		got, err := servedFingerprint(ctx, addr, name)
		if err == nil {
			refused = 0
		} else if refused++; refused >= refusals {
			return fmt.Errorf("connexion à %s impossible : %w", addr, err)
		}
		switch {
		case err != nil:
			good, last = 0, fmt.Errorf("connexion à %s impossible : %w", addr, err)
		case got != want:
			good, last = 0, fmt.Errorf("%s présente encore un autre certificat (empreinte %s…)", addr, got[:16])
		default:
			good++
		}
		if good == 3 {
			return nil
		}
		wait := time.Second
		if good > 0 {
			wait = 150 * time.Millisecond
		}
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if last == nil {
		last = fmt.Errorf("réponses instables de %s", addr)
	}
	return last
}

func servedFingerprint(ctx context.Context, addr, name string) (string, error) {
	// Seule l'empreinte compte ici ; aucune donnée n'est échangée.
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: &tls.Config{ServerName: name, InsecureSkipVerify: true}}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	return pki.SHA256(conn.(*tls.Conn).ConnectionState().PeerCertificates[0]), nil
}
