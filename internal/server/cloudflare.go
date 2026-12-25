package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Variables pour que les tests puissent viser un faux service.
var (
	cloudflareAPI      = "https://api.cloudflare.com/client/v4"
	letsEncrypt        = "https://acme-v02.api.letsencrypt.org/directory"
	letsEncryptStaging = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

// dnsProvider publie la preuve de propriété d'un domaine et renvoie de quoi l'effacer.
type dnsProvider interface {
	Present(ctx context.Context, fqdn, value string) (cleanup func(context.Context) error, err error)
}

// hookDNS délègue à un script déclaré dans server.json.
type hookDNS struct{ argv []string }

func (h hookDNS) Present(ctx context.Context, fqdn, value string) (func(context.Context) error, error) {
	if _, err := runCommand(ctx, h.argv, []string{"present", fqdn, value}, ""); err != nil {
		return nil, err
	}
	return func(ctx context.Context) error {
		_, err := runCommand(ctx, h.argv, []string{"cleanup", fqdn, value}, "")
		return err
	}, nil
}

// cloudflareDNS utilise un jeton API limité au droit « DNS : Modifier ».
type cloudflareDNS struct{ token string }

type cfZone struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (c cloudflareDNS) call(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, cloudflareAPI+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	cli := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirection refusée") }}
	resp, err := cli.Do(req)
	if err != nil {
		return fmt.Errorf("Cloudflare injoignable : %w", err)
	}
	defer resp.Body.Close()
	var r struct {
		Success bool `json:"success"`
		Errors  []struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
		Result json.RawMessage `json:"result"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&r); err != nil {
		return fmt.Errorf("réponse inattendue de Cloudflare (%s)", resp.Status)
	}
	if !r.Success || resp.StatusCode >= 300 {
		var msgs []string
		for _, e := range r.Errors {
			msgs = append(msgs, fmt.Sprintf("%s (%d)", e.Message, e.Code))
		}
		hint := ""
		if resp.StatusCode == 400 || resp.StatusCode == 401 || resp.StatusCode == 403 {
			hint = ". Vérifiez le jeton et son droit « DNS : Modifier » (DNS Edit)"
		}
		return fmt.Errorf("Cloudflare a refusé la demande : %s%s", strings.Join(msgs, ", "), hint)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(r.Result, out)
}

// zones sert à contrôler le jeton dès sa saisie.
func (c cloudflareDNS) zones(ctx context.Context) ([]string, error) {
	var z []cfZone
	if err := c.call(ctx, "GET", "/zones?per_page=50", nil, &z); err != nil {
		return nil, err
	}
	if len(z) == 0 {
		return nil, errors.New("ce jeton ne donne accès à aucun domaine : donnez-lui le droit « DNS : Modifier » sur vos domaines")
	}
	var out []string
	for _, x := range z {
		out = append(out, x.Name)
	}
	slices.Sort(out)
	return out, nil
}

// zoneFor cherche la zone la plus précise : a.b.exemple.fr, b.exemple.fr, exemple.fr…
func (c cloudflareDNS) zoneFor(ctx context.Context, name string) (cfZone, error) {
	labels := strings.Split(strings.TrimPrefix(name, "_acme-challenge."), ".")
	for i := 0; i < len(labels)-1; i++ {
		cand := strings.Join(labels[i:], ".")
		var z []cfZone
		if err := c.call(ctx, "GET", "/zones?name="+url.QueryEscape(cand), nil, &z); err != nil {
			return cfZone{}, err
		}
		if len(z) > 0 {
			return z[0], nil
		}
	}
	return cfZone{}, fmt.Errorf("le domaine %s n'est pas dans les zones accessibles avec ce jeton Cloudflare", strings.Join(labels, "."))
}

func (c cloudflareDNS) Present(ctx context.Context, fqdn, value string) (func(context.Context) error, error) {
	z, err := c.zoneFor(ctx, fqdn)
	if err != nil {
		return nil, err
	}
	base := "/zones/" + url.PathEscape(z.ID) + "/dns_records"
	var rec struct {
		ID string `json:"id"`
	}
	if err := c.call(ctx, "POST", base, map[string]any{"type": "TXT", "name": fqdn, "content": `"` + value + `"`, "ttl": 60}, &rec); err != nil {
		return nil, err
	}
	return func(ctx context.Context) error {
		return c.call(ctx, "DELETE", base+"/"+url.PathEscape(rec.ID), nil, nil)
	}, nil
}

// ---- Sources Cloudflare créées depuis l'interface ----

// isLetsEncrypt dit si une adresse ACME est celle de Let's Encrypt, en service réel ou en essai.
func isLetsEncrypt(directory string) bool {
	u, err := url.Parse(directory)
	return err == nil && u.Scheme == "https" && strings.HasSuffix(strings.ToLower(u.Hostname()), ".api.letsencrypt.org")
}

// ManagedIssuer est une source Let's Encrypt + Cloudflare ; son jeton est chiffré.
type ManagedIssuer struct {
	Name     string `json:"name"`
	Email    string `json:"email"`
	Staging  bool   `json:"staging"`
	TokenEnc string `json:"tokenEnc"`
	// Domaines ouverts par le jeton au dernier contrôle, pour l'affichage seulement.
	Zones []string `json:"zones,omitempty"`
}

func (s *Server) buildManaged(m ManagedIssuer) (Issuer, error) {
	tok, err := s.store.Unseal(m.TokenEnc, "cloudflare:"+m.Name)
	if err != nil {
		return nil, err
	}
	dir := letsEncrypt
	if m.Staging {
		dir = letsEncryptStaging
	}
	return &acmeIssuer{srv: s, dns: cloudflareDNS{tok},
		cfg: IssuerConfig{Name: m.Name, Type: "acme", Directory: dir, Email: m.Email, Challenge: "dns-01", DNSWait: 30}}, nil
}

func (s *Server) issuer(name string) Issuer {
	s.issuersMu.RLock()
	defer s.issuersMu.RUnlock()
	return s.issuers[name]
}

func (s *Server) setIssuer(name string, is Issuer) {
	s.issuersMu.Lock()
	defer s.issuersMu.Unlock()
	if is == nil {
		delete(s.issuers, name)
	} else {
		s.issuers[name] = is
	}
}

func (s *Server) cloudflareAdd(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Name, Email, Token string
		Staging            bool
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	in.Name, in.Token, in.Email = strings.TrimSpace(in.Name), strings.TrimSpace(in.Token), strings.TrimSpace(in.Email)
	if in.Name == "" || len(in.Name) > 100 {
		return nil, bad("donnez un nom à la source")
	}
	if !strings.Contains(in.Email, "@") {
		return nil, bad("indiquez une adresse e-mail valide")
	}
	if s.issuer(in.Name) != nil {
		return nil, bad("une source porte déjà le nom %q", in.Name)
	}
	zones, err := s.checkToken(r.Context(), in.Token)
	if err != nil {
		return nil, err
	}
	m := ManagedIssuer{Name: in.Name, Email: in.Email, Staging: in.Staging, TokenEnc: s.store.Seal(in.Token, "cloudflare:"+in.Name), Zones: zones}
	is, err := s.buildManaged(m)
	if err != nil {
		return nil, err
	}
	if err := s.store.Update(func(d *DB) error {
		for _, x := range d.Issuers {
			if x.Name == m.Name {
				return bad("une source porte déjà le nom %q", m.Name)
			}
		}
		d.Issuers = append(d.Issuers, m)
		return nil
	}); err != nil {
		return nil, err
	}
	s.setIssuer(m.Name, is)
	s.eventBy(r, "info", "Source %s ajoutée (Let's Encrypt avec Cloudflare)", m.Name)
	return map[string]any{"zones": zones}, nil
}

func (s *Server) checkToken(ctx context.Context, tok string) ([]string, error) {
	if len(tok) < 20 || len(tok) > 500 || strings.ContainsAny(tok, " \r\n\t") {
		return nil, bad("ce jeton API semble incomplet : copiez-le en entier")
	}
	return cloudflareDNS{tok}.zones(ctx)
}

func (s *Server) cloudflareToken(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct{ Name, Token string }
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	in.Token = strings.TrimSpace(in.Token)
	zones, err := s.checkToken(r.Context(), in.Token)
	if err != nil {
		return nil, err
	}
	var m ManagedIssuer
	if err := s.store.Update(func(d *DB) error {
		for i := range d.Issuers {
			if d.Issuers[i].Name == in.Name {
				d.Issuers[i].TokenEnc = s.store.Seal(in.Token, "cloudflare:"+in.Name)
				d.Issuers[i].Zones = zones
				m = d.Issuers[i]
				return nil
			}
		}
		return errNotFound
	}); err != nil {
		return nil, err
	}
	is, err := s.buildManaged(m)
	if err != nil {
		return nil, err
	}
	s.setIssuer(m.Name, is)
	s.eventBy(r, "info", "Jeton Cloudflare remplacé pour %s", m.Name)
	return map[string]any{"zones": zones}, nil
}

// cloudflareRename change le nom d'une source. Ce nom sert aussi de clé : il lie le jeton et le compte ACME chiffrés,
// et chaque certificat le porte. Tout change donc ensemble, sans rien redemander à Cloudflare ni à Let's Encrypt.
func (s *Server) cloudflareRename(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct{ Name, NewName string }
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	in.NewName = strings.TrimSpace(in.NewName)
	if in.NewName == "" || len(in.NewName) > 100 {
		return nil, bad("donnez un nom à la source")
	}
	if in.NewName == in.Name {
		return nil, nil
	}
	if err := s.renameIssuer(in.Name, in.NewName); err != nil {
		return nil, err
	}
	s.eventBy(r, "info", "Source %s renommée en %s", in.Name, in.NewName)
	return nil, nil
}

func (s *Server) renameIssuer(from, to string) error {
	// Gardé pendant tout le changement : personne ne voit une source sous un nom que ses certificats n'ont pas encore.
	s.issuersMu.Lock()
	defer s.issuersMu.Unlock()
	if s.issuers[to] != nil {
		return bad("une source porte déjà le nom %q", to)
	}
	var is Issuer
	if err := s.store.Update(func(d *DB) error {
		i := slices.IndexFunc(d.Issuers, func(m ManagedIssuer) bool { return m.Name == from })
		if i < 0 {
			return errNotFound
		}
		reseal := func(enc, kind string) (string, error) {
			p, err := s.store.Unseal(enc, kind+from)
			if err != nil {
				return "", err
			}
			return s.store.Seal(p, kind+to), nil
		}
		m := &d.Issuers[i]
		tok, err := reseal(m.TokenEnc, "cloudflare:")
		if err != nil {
			return err
		}
		m.Name, m.TokenEnc = to, tok
		// Un compte resté sous ce nom vient d'une source supprimée : il ne doit pas servir à celle-ci.
		delete(d.ACMEKeys, to)
		if enc := d.ACMEKeys[from]; enc != "" {
			if d.ACMEKeys[to], err = reseal(enc, "acme:"); err != nil {
				return err
			}
			delete(d.ACMEKeys, from)
		}
		for id, c := range d.Certificates {
			if c.Source != "issuer" || c.Issuer != from {
				continue
			}
			if _, busy := s.inflight.Load(id); busy { // la demande en cours utilise encore l'ancien nom
				return bad("une demande est en cours avec cette source : réessayez dans quelques minutes")
			}
			c.Issuer = to
		}
		for _, t := range d.Trash {
			if t.Cert.Source == "issuer" && t.Cert.Issuer == from {
				t.Cert.Issuer = to
			}
		}
		is, err = s.buildManaged(*m)
		return err
	}); err != nil {
		return err
	}
	delete(s.issuers, from)
	s.issuers[to] = is
	return nil
}

// watchZones relève chaque jour les domaines de chaque jeton : ils changent dans Cloudflare, sans passer par ici.
func (s *Server) watchZones(ctx context.Context) {
	for {
		s.refreshZones(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(24 * time.Hour):
		}
	}
}

func (s *Server) refreshZones(ctx context.Context) {
	for _, m := range s.store.View().Issuers {
		tok, err := s.store.Unseal(m.TokenEnc, "cloudflare:"+m.Name)
		if err != nil {
			continue
		}
		zones, err := cloudflareDNS{tok}.zones(ctx)
		if err != nil || slices.Equal(zones, m.Zones) { // en cas de coupure, la liste connue reste affichée
			continue
		}
		s.store.Update(func(d *DB) error {
			for i := range d.Issuers {
				if d.Issuers[i].TokenEnc == m.TokenEnc { // sinon, renommée ou jeton changé entre-temps
					d.Issuers[i].Zones = zones
				}
			}
			return nil
		})
	}
}

func (s *Server) cloudflareDelete(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct{ Name string }
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	if err := s.store.Update(func(d *DB) error {
		for _, c := range d.Certificates {
			if c.Source == "issuer" && c.Issuer == in.Name {
				return bad("le certificat %s utilise encore cette source", c.Name)
			}
		}
		n := len(d.Issuers)
		d.Issuers = slices.DeleteFunc(d.Issuers, func(m ManagedIssuer) bool { return m.Name == in.Name })
		if len(d.Issuers) == n {
			return errNotFound
		}
		return nil
	}); err != nil {
		return nil, err
	}
	s.setIssuer(in.Name, nil)
	s.eventBy(r, "warn", "Source %s supprimée", in.Name)
	return nil, nil
}
