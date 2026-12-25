package server

import (
	"net"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"certmanager/internal/pki"
)

// Autorités créées dans l'interface, pour signer les certificats des noms internes. Elles n'ont aucun lien avec celle que les
// agents reconnaissent (serverca.go). Contrairement aux sources local_ca de server.json, leur clé est dans la base, chiffrée,
// et leur certificat limite lui-même les domaines qu'elles peuvent signer.

// LocalAuthority est une de ces autorités. La renommer ne change que Name, pas le nom écrit dans son certificat.
type LocalAuthority struct {
	Name   string `json:"name"`
	PEM    string `json:"pem"`
	KeyEnc string `json:"keyEnc"`
	Days   int    `json:"days"`             // durée des certificats qu'elle signe
	Warned bool   `json:"warned,omitempty"` // fin proche déjà signalée
}

const (
	sealCA          = "local-ca:"
	authorityNotice = 365 * 24 * time.Hour // il faut du temps pour installer la suivante sur tous les postes
)

// authorityDays : 90 jours quand un agent installe le certificat, un an quand il faut le poser à la main.
var authorityDays = []int{90, 365}

func (s *Server) buildAuthority(a LocalAuthority) (Issuer, error) {
	plain, err := s.store.Unseal(a.KeyEnc, sealCA+a.Name)
	if err != nil {
		return nil, err
	}
	if err := checkPair(a.PEM, plain); err != nil {
		return nil, err
	}
	key, err := pki.ParseKey([]byte(plain))
	if err != nil {
		return nil, err
	}
	return &localCA{onePEM(a.PEM), key, a.Days}, nil
}

func (db *DB) hasSource(name string) bool {
	return slices.ContainsFunc(db.Issuers, func(m ManagedIssuer) bool { return m.Name == name }) ||
		slices.ContainsFunc(db.Authorities, func(a LocalAuthority) bool { return a.Name == name })
}

// canIssue refuse tout de suite un nom que les postes n'accepteraient pas de cette source.
func (s *Server) canIssue(source string, names []string) error {
	is := s.issuer(source)
	if is == nil {
		return bad("choisissez une source de certificats")
	}
	if ca, ok := is.(*localCA); ok {
		if out := pki.Outside(ca.cert, names); len(out) > 0 {
			return bad("la source %q ne peut pas signer %s : elle est limitée à %s et aux adresses IP privées", source, strings.Join(out, ", "), strings.Join(ca.cert.PermittedDNSDomains, ", "))
		}
	}
	return nil
}

// Terminaisons publiques trop larges. Celles des pays ont toutes deux lettres.
var publicEnds = []string{"com", "net", "org", "info", "biz", "edu", "gov", "mil", "int", "app", "dev", "cloud", "online", "site", "shop", "store", "tech", "xyz",
	"co.uk", "org.uk", "gouv.fr", "asso.fr", "com.br", "com.au", "co.jp"}

func authorityDomains(in []string) ([]string, error) {
	for i, d := range in {
		in[i] = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(d), "*"), ".")
	}
	out, err := pki.CleanDomains(in)
	if err != nil {
		return nil, bad("%v", err)
	}
	if len(out) > 50 {
		return nil, bad("indiquez 50 domaines au plus")
	}
	for _, d := range out {
		if net.ParseIP(d) != nil {
			return nil, bad("indiquez seulement des domaines : les adresses IP privées sont toujours permises")
		}
		if len(d) == 2 || slices.Contains(publicEnds, d) {
			return nil, bad("%q couvrirait une partie d'Internet : indiquez votre domaine en entier", d)
		}
	}
	return out, nil
}

func (s *Server) authorityAdd(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Name        string
		Domains     []string
		Years, Days int
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || utf8.RuneCountInString(in.Name) > 50 { // un certificat accepte 64 caractères
		return nil, bad("donnez à l'autorité un nom de 50 caractères au plus")
	}
	domains, err := authorityDomains(in.Domains)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(caChoices, in.Years) {
		return nil, errCAYears
	}
	if !slices.Contains(authorityDays, in.Days) {
		return nil, bad("choisissez des certificats de 90 jours ou d'un an")
	}
	if s.issuer(in.Name) != nil {
		return nil, bad("une source porte déjà le nom %q", in.Name)
	}
	// Quelques lettres de plus : deux autorités de même nom se confondent dans certains programmes.
	cert, key, err := pki.NewLimitedCA(in.Name+" "+newID()[:4], in.Years, domains)
	if err != nil {
		return nil, err
	}
	kp, err := pki.KeyPEM(key)
	if err != nil {
		return nil, err
	}
	a := LocalAuthority{Name: in.Name, PEM: pki.CertPEM(cert), KeyEnc: s.store.Seal(kp, sealCA+in.Name), Days: in.Days}
	is, err := s.buildAuthority(a)
	if err != nil {
		return nil, err
	}
	if err := s.store.Update(func(d *DB) error {
		if d.hasSource(a.Name) {
			return bad("une source porte déjà le nom %q", a.Name)
		}
		d.Authorities = append(d.Authorities, a)
		return nil
	}); err != nil {
		return nil, err
	}
	s.setIssuer(a.Name, is)
	s.eventBy(r, "warn", "Autorité interne %q créée par %s pour %s", a.Name, s.who(r), strings.Join(domains, ", "))
	return nil, nil
}

// checkAuthorities prévient une fois, assez tôt pour changer d'autorité sans coupure.
func (s *Server) checkAuthorities(db *DB, now time.Time) {
	for _, a := range db.Authorities {
		c := onePEM(a.PEM)
		if a.Warned || c == nil || c.NotAfter.Sub(now) > authorityNotice {
			continue
		}
		if err := s.store.Update(func(d *DB) error {
			for i := range d.Authorities {
				if d.Authorities[i].PEM == a.PEM {
					d.Authorities[i].Warned = true
				}
			}
			return nil
		}); err != nil {
			continue
		}
		s.event("error", "L'autorité interne %q expire le %s : créez-en une autre et installez-la sur vos postes avant", a.Name, c.NotAfter.Format("02/01/2006"))
	}
}

// authorityView ne contient que le certificat, fait pour être distribué.
type authorityView struct {
	CN          string    `json:"cn"`
	PEM         string    `json:"pem"`
	Until       time.Time `json:"until"`
	Fingerprint string    `json:"fingerprint"`
	Thumbprint  string    `json:"thumbprint"`
	Domains     []string  `json:"domains"` // vide : aucune limite, pour une autorité de server.json
	Days        int       `json:"days"`
}

// authorityViewOf est nil pour une source qui n'est pas une autorité interne.
func (s *Server) authorityViewOf(name string) *authorityView {
	ca, ok := s.issuer(name).(*localCA)
	if !ok {
		return nil
	}
	c := ca.cert
	return &authorityView{c.Subject.CommonName, pki.CertPEM(c), c.NotAfter, pki.SHA256(c), pki.SHA1(c), c.PermittedDNSDomains, ca.days}
}
