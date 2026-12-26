package server

import (
	"cmp"
	"context"
	"encoding/base64"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Variables pour que les tests puissent viser un faux service.
var (
	letsEncrypt        = "https://acme-v02.api.letsencrypt.org/directory"
	letsEncryptStaging = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

// ---- Sources ACME créées depuis l'interface ----

// isLetsEncrypt dit si une adresse ACME est celle de Let's Encrypt, en service réel ou en essai.
func isLetsEncrypt(directory string) bool {
	u, err := url.Parse(directory)
	return err == nil && u.Scheme == "https" && strings.HasSuffix(strings.ToLower(u.Hostname()), ".api.letsencrypt.org")
}

// ManagedIssuer est une source créée depuis l'interface : une autorité ACME, et le fournisseur DNS qui publie les preuves.
type ManagedIssuer struct {
	Name     string `json:"name"`
	Email    string `json:"email"`
	Staging  bool   `json:"staging"`
	Provider string `json:"provider,omitempty"` // vide : Cloudflare, seul fournisseur avant la 1.29
	TokenEnc string `json:"tokenEnc"`           // clés du fournisseur DNS, chiffrées
	// Domaines ouverts par ces clés au dernier contrôle, pour l'affichage seulement.
	Zones []string `json:"zones,omitempty"`

	Directory string `json:"directory,omitempty"` // vide : Let's Encrypt
	EABKid    string `json:"eabKid,omitempty"`
	EABEnc    string `json:"eabEnc,omitempty"`
}

// Contextes de chiffrement : une valeur chiffrée ne s'ouvre qu'avec son usage et le nom de sa source.
// « cloudflare: » sert à tous les fournisseurs, pour que les sources d'avant la 1.29 restent lisibles.
const (
	sealDNS = "cloudflare:"
	sealEAB = "eab:"
	sealKey = "acme:"
)

func (m *ManagedIssuer) provider() string { return cmp.Or(m.Provider, "cloudflare") }

const defaultAuthority = "Let's Encrypt"

// authority est le nom de l'autorité, pour l'affichage.
func (m *ManagedIssuer) authority() string {
	if u, err := url.Parse(m.Directory); err == nil && u.Host != "" {
		return u.Host
	}
	return defaultAuthority
}

func (s *Server) sourceDNS(m ManagedIssuer) (dnsAccount, error) {
	keys, err := s.store.Unseal(m.TokenEnc, sealDNS+m.Name)
	if err != nil {
		return nil, err
	}
	return openDNS(m.provider(), keys)
}

func (s *Server) buildManaged(m ManagedIssuer) (Issuer, error) {
	dns, err := s.sourceDNS(m)
	if err != nil {
		return nil, err
	}
	is := &acmeIssuer{srv: s, dns: dns, watchDNS: m.provider() != "cloudflare",
		cfg: IssuerConfig{Name: m.Name, Type: "acme", Directory: letsEncrypt, Email: m.Email, Challenge: "dns-01", DNSWait: 30}}
	if m.Staging {
		is.cfg.Directory = letsEncryptStaging
	}
	if m.Directory != "" {
		is.cfg.Directory, is.http = m.Directory, newPublicClient()
	}
	if m.EABKid != "" {
		is.cfg.EABKid = m.EABKid
		if is.cfg.EABHmac, err = s.store.Unseal(m.EABEnc, sealEAB+m.Name); err != nil {
			return nil, err
		}
	}
	return is, nil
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

func (s *Server) sourceAdd(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Name, Email, Provider      string
		Staging                    bool
		Directory, EABKid, EABHmac string
		dnsKeys
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	m := ManagedIssuer{Name: strings.TrimSpace(in.Name), Email: strings.TrimSpace(in.Email), Staging: in.Staging, Provider: in.Provider}
	if m.Name == "" || len(m.Name) > 100 {
		return nil, bad("donnez un nom à la source")
	}
	if !strings.Contains(m.Email, "@") {
		return nil, bad("indiquez une adresse e-mail valide")
	}
	if s.issuer(m.Name) != nil {
		return nil, bad("une source porte déjà le nom %q", m.Name)
	}
	hmac := ""
	if in.Directory != "" {
		var err error
		if m.Directory, err = directoryURL(in.Directory); err != nil {
			return nil, err
		}
		if m.EABKid, hmac, err = eabKeys(in.EABKid, in.EABHmac); err != nil {
			return nil, err
		}
		m.Staging = false
		if isLetsEncrypt(m.Directory) { // adresse retapée à la main : c'est la source habituelle
			u, _ := url.Parse(m.Directory)
			m.Staging, m.Directory, m.EABKid, hmac = strings.Contains(strings.ToLower(u.Hostname()), "staging"), "", "", ""
		}
	}
	keys, zones, err := checkKeys(r.Context(), m.provider(), in.dnsKeys)
	if err != nil {
		return nil, err
	}
	m.Zones, m.TokenEnc = zones, s.store.Seal(keys, sealDNS+m.Name)
	if m.EABKid != "" {
		m.EABEnc = s.store.Seal(hmac, sealEAB+m.Name)
	}
	is, err := s.buildManaged(m)
	if err != nil {
		return nil, err
	}
	if m.Directory != "" {
		if err := s.checkAuthority(r.Context(), is.(*acmeIssuer)); err != nil {
			return nil, err
		}
	}
	if err := s.store.Update(func(d *DB) error {
		if d.hasSource(m.Name) {
			return bad("une source porte déjà le nom %q", m.Name)
		}
		d.Issuers = append(d.Issuers, m)
		return nil
	}); err != nil {
		return nil, err
	}
	s.setIssuer(m.Name, is)
	s.eventBy(r, "info", "Source %s ajoutée (%s, DNS chez %s)", m.Name, m.authority(), dnsNames[m.provider()])
	return map[string]any{"zones": zones}, nil
}

// checkAuthority ouvre le compte tout de suite : une adresse ou un code EAB faux se voit à l'ajout, pas au premier certificat.
func (s *Server) checkAuthority(ctx context.Context, is *acmeIssuer) error {
	name := is.cfg.Name
	_, had := s.store.View().ACMEKeys[name]
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if _, err := is.client(ctx); err != nil {
		if !had { // rien ne doit rester d'un ajout refusé
			s.store.Update(func(d *DB) error { delete(d.ACMEKeys, name); return nil })
		}
		return bad("l'autorité n'a pas accepté la source : %v", err)
	}
	return nil
}

// eabKeys contrôle les codes qui relient la source à un compte déjà ouvert chez l'autorité.
func eabKeys(kid, hmac string) (string, string, error) {
	kid, hmac = strings.TrimSpace(kid), strings.TrimSpace(hmac)
	if kid == "" && hmac == "" {
		return "", "", nil
	}
	hmac = strings.TrimRight(strings.NewReplacer("+", "-", "/", "_").Replace(hmac), "=")
	b, err := base64.RawURLEncoding.DecodeString(hmac)
	if kid == "" || len(kid) > 500 || err != nil || len(b) < 16 {
		return "", "", bad("les codes EAB semblent incomplets : copiez l'identifiant (KID) et la clé (HMAC) en entier")
	}
	return kid, hmac, nil
}

// checkKeys essaie les clés chez le fournisseur et renvoie les domaines qu'elles ouvrent.
func checkKeys(ctx context.Context, provider string, in dnsKeys) (keys string, zones []string, err error) {
	if keys, err = in.secret(provider); err != nil {
		return "", nil, err
	}
	dns, err := openDNS(provider, keys)
	if err != nil {
		return "", nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second) // l'interface attend la réponse moins d'une minute
	defer cancel()
	zones, err = dns.zones(ctx)
	return keys, zones, err
}

func (s *Server) sourceKeys(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Name string
		dnsKeys
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	find := func(d *DB) *ManagedIssuer {
		if i := slices.IndexFunc(d.Issuers, func(m ManagedIssuer) bool { return m.Name == in.Name }); i >= 0 {
			return &d.Issuers[i]
		}
		return nil
	}
	old := find(s.store.View())
	if old == nil {
		return nil, errNotFound
	}
	provider := old.provider()
	keys, zones, err := checkKeys(r.Context(), provider, in.dnsKeys)
	if err != nil {
		return nil, err
	}
	var m ManagedIssuer
	if err := s.store.Update(func(d *DB) error {
		x := find(d)
		if x == nil || x.provider() != provider { // supprimée ou remplacée entre-temps
			return errNotFound
		}
		x.TokenEnc, x.Zones = s.store.Seal(keys, sealDNS+in.Name), zones
		m = *x
		return nil
	}); err != nil {
		return nil, err
	}
	is, err := s.buildManaged(m)
	if err != nil {
		return nil, err
	}
	s.setIssuer(m.Name, is)
	s.eventBy(r, "info", "Clé %s remplacée pour %s", dnsNames[provider], m.Name)
	return map[string]any{"zones": zones}, nil
}

// sourceRename change le nom d'une source. Ce nom sert aussi de clé : il lie les clés et le compte ACME chiffrés,
// et chaque certificat le porte. Tout change donc ensemble, sans rien redemander au fournisseur DNS ni à l'autorité.
func (s *Server) sourceRename(_ http.ResponseWriter, r *http.Request) (any, error) {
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
		j := slices.IndexFunc(d.Authorities, func(a LocalAuthority) bool { return a.Name == from })
		if i < 0 && j < 0 {
			return errNotFound
		}
		reseal := func(enc, kind string) (string, error) {
			p, err := s.store.Unseal(enc, kind+from)
			if err != nil {
				return "", err
			}
			return s.store.Seal(p, kind+to), nil
		}
		var err error
		if j >= 0 { // le certificat de l'autorité garde son nom : il est déjà installé sur des postes
			a := &d.Authorities[j]
			if a.KeyEnc, err = reseal(a.KeyEnc, sealCA); err != nil {
				return err
			}
			a.Name = to
			is, err = s.buildAuthority(*a)
		} else {
			m := &d.Issuers[i]
			if m.TokenEnc, err = reseal(m.TokenEnc, sealDNS); err != nil {
				return err
			}
			if m.EABEnc != "" {
				if m.EABEnc, err = reseal(m.EABEnc, sealEAB); err != nil {
					return err
				}
			}
			m.Name = to
			is, err = s.buildManaged(*m)
		}
		if err != nil {
			return err
		}
		// Un compte resté sous ce nom vient d'une source supprimée : il ne doit pas servir à celle-ci.
		delete(d.ACMEKeys, to)
		if enc := d.ACMEKeys[from]; enc != "" {
			if d.ACMEKeys[to], err = reseal(enc, sealKey); err != nil {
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
		return nil
	}); err != nil {
		return err
	}
	delete(s.issuers, from)
	s.issuers[to] = is
	return nil
}

// watchZones relève chaque jour les domaines de chaque source : ils changent chez le fournisseur, sans passer par ici.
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
		dns, err := s.sourceDNS(m)
		if err != nil {
			continue
		}
		zones, err := dns.zones(ctx)
		if err != nil || slices.Equal(zones, m.Zones) { // en cas de coupure, la liste connue reste affichée
			continue
		}
		s.store.Update(func(d *DB) error {
			for i := range d.Issuers {
				if d.Issuers[i].TokenEnc == m.TokenEnc { // sinon, renommée ou clé changée entre-temps
					d.Issuers[i].Zones = zones
				}
			}
			return nil
		})
	}
}

func (s *Server) sourceDelete(_ http.ResponseWriter, r *http.Request) (any, error) {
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
		for _, t := range d.Trash { // restauré, il ne pourrait plus être renouvelé
			if t.Cert.Source == "issuer" && t.Cert.Issuer == in.Name {
				return bad("le certificat %s, dans la corbeille, utilise encore cette source : supprimez-le d'abord définitivement", t.Cert.Name)
			}
		}
		n := len(d.Issuers) + len(d.Authorities)
		d.Issuers = slices.DeleteFunc(d.Issuers, func(m ManagedIssuer) bool { return m.Name == in.Name })
		d.Authorities = slices.DeleteFunc(d.Authorities, func(a LocalAuthority) bool { return a.Name == in.Name })
		if len(d.Issuers)+len(d.Authorities) == n {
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
