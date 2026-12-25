// Package pki regroupe la lecture, la création et la vérification des certificats.
package pki

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"regexp"
	"strings"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// Material est un certificat complet, prêt à être installé.
type Material struct {
	Leaf  *x509.Certificate
	Chain []*x509.Certificate
	Key   crypto.Signer
}

func SHA256(c *x509.Certificate) string { s := sha256.Sum256(c.Raw); return hex.EncodeToString(s[:]) }

// SHA1 est l'empreinte utilisée par Windows (« thumbprint »).
func SHA1(c *x509.Certificate) string {
	s := sha1.Sum(c.Raw)
	return strings.ToUpper(hex.EncodeToString(s[:]))
}

func CertPEM(certs ...*x509.Certificate) string {
	var b bytes.Buffer
	for _, c := range certs {
		pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	return b.String()
}

func KeyPEM(k crypto.Signer) (string, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

func ParseKey(data []byte) (crypto.Signer, error) {
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			return nil, errors.New("aucune clé privée trouvée")
		}
		if b.Type == "ENCRYPTED PRIVATE KEY" || strings.Contains(b.Headers["Proc-Type"], "ENCRYPTED") {
			return nil, errors.New("la clé privée est protégée par un mot de passe : importez un fichier PFX, ou déchiffrez-la d'abord")
		}
		if !strings.HasSuffix(b.Type, "PRIVATE KEY") {
			continue
		}
		if k, err := x509.ParsePKCS8PrivateKey(b.Bytes); err == nil {
			if s, ok := k.(crypto.Signer); ok {
				return s, nil
			}
		}
		if k, err := x509.ParsePKCS1PrivateKey(b.Bytes); err == nil {
			return k, nil
		}
		if k, err := x509.ParseECPrivateKey(b.Bytes); err == nil {
			return k, nil
		}
		return nil, errors.New("format de clé privée non reconnu")
	}
}

// ParseCerts lit tous les certificats d'un texte PEM (ou un certificat DER).
func ParseCerts(data []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest := data
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" && b.Type != "TRUSTED CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("certificat illisible : %w", err)
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		if c, err := x509.ParseCertificate(data); err == nil {
			return []*x509.Certificate{c}, nil
		}
		return nil, errors.New("aucun certificat trouvé dans ces données")
	}
	return out, nil
}

func samePub(a, b any) bool {
	k, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && k.Equal(b)
}

// Assemble retrouve le certificat qui correspond à la clé et remet la chaîne dans l'ordre.
func Assemble(certs []*x509.Certificate, key crypto.Signer) (*Material, error) {
	m := &Material{Key: key}
	var pool []*x509.Certificate
	for _, c := range certs {
		if m.Leaf == nil && samePub(c.PublicKey, key.Public()) {
			m.Leaf = c
		} else {
			pool = append(pool, c)
		}
	}
	if m.Leaf == nil {
		return nil, errors.New("la clé privée ne correspond à aucun des certificats fournis")
	}
	cur := m.Leaf
	for len(m.Chain) < 10 && !bytes.Equal(cur.RawIssuer, cur.RawSubject) {
		var next *x509.Certificate
		for _, c := range pool {
			// Les racines (auto-signées) ne sont pas envoyées aux clients.
			if bytes.Equal(c.RawSubject, cur.RawIssuer) && cur.CheckSignatureFrom(c) == nil {
				next = c
				break
			}
		}
		if next == nil || bytes.Equal(next.RawIssuer, next.RawSubject) {
			break
		}
		m.Chain = append(m.Chain, next)
		cur = next
	}
	return m, nil
}

func ParsePFX(data []byte, password string) (*Material, error) {
	k, leaf, cas, err := pkcs12.DecodeChain(data, password)
	if err != nil {
		if errors.Is(err, pkcs12.ErrIncorrectPassword) {
			return nil, errors.New("mot de passe du fichier PFX incorrect")
		}
		return nil, fmt.Errorf("fichier PFX illisible : %w", err)
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("type de clé non pris en charge dans le fichier PFX")
	}
	return Assemble(append([]*x509.Certificate{leaf}, cas...), s)
}

// EncodeModernPFX chiffre en AES-256 : Windows Server 2019, Windows 10 (1709), Java 8u301, OpenSSL 1.1 ou plus récents.
func EncodeModernPFX(m *Material, password string) ([]byte, error) {
	return pkcs12.Modern2023.Encode(m.Key, m.Leaf, m.Chain, password)
}

// EncodePFX produit un PKCS#12 lisible par toutes les versions de Windows et de Java, avec un chiffrement ancien.
func EncodePFX(m *Material, password string) ([]byte, error) {
	return pkcs12.LegacyDES.Encode(m.Key, m.Leaf, m.Chain, password)
}

func NewKey(kind string) (crypto.Signer, error) {
	switch kind {
	case "", "rsa2048":
		return rsa.GenerateKey(rand.Reader, 2048)
	case "rsa4096":
		return rsa.GenerateKey(rand.Reader, 4096)
	case "ecdsa":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	return nil, fmt.Errorf("type de clé inconnu : %q", kind)
}

var domainRe = regexp.MustCompile(`^(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func CleanDomains(in []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, d := range in {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "" || seen[d] {
			continue
		}
		if net.ParseIP(d) == nil && (len(d) > 253 || !domainRe.MatchString(d)) {
			return nil, fmt.Errorf("nom de domaine invalide : %q", d)
		}
		seen[d] = true
		out = append(out, d)
	}
	if len(out) == 0 {
		return nil, errors.New("indiquez au moins un nom de domaine")
	}
	return out, nil
}

func split(domains []string) (dns []string, ips []net.IP) {
	for _, d := range domains {
		if ip := net.ParseIP(d); ip != nil {
			ips = append(ips, ip)
		} else {
			dns = append(dns, d)
		}
	}
	return
}

func NewCSR(key crypto.Signer, domains []string, org, country string) ([]byte, error) {
	dns, ips := split(domains)
	t := &x509.CertificateRequest{DNSNames: dns, IPAddresses: ips}
	if len(domains[0]) <= 64 {
		t.Subject.CommonName = domains[0]
	}
	if org != "" {
		t.Subject.Organization = []string{org}
	}
	if country != "" {
		t.Subject.Country = []string{strings.ToUpper(country)}
	}
	return x509.CreateCertificateRequest(rand.Reader, t, key)
}

func CSRPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

// Covers vérifie que le certificat est valable pour chacun des domaines demandés.
func Covers(c *x509.Certificate, domains []string) error {
	for _, d := range domains {
		probe := d
		if strings.HasPrefix(d, "*.") {
			probe = "x" + d[1:]
		}
		if err := c.VerifyHostname(probe); err != nil {
			return fmt.Errorf("le certificat reçu ne couvre pas %s", d)
		}
	}
	return nil
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	return n.Add(n, big.NewInt(1))
}

// NewCA crée une autorité valable dix ans.
func NewCA(cn string) (*x509.Certificate, crypto.Signer, error) { return NewCAFor(cn, 10) }

func NewCAFor(cn string, years int) (*x509.Certificate, crypto.Signer, error) {
	key, err := NewKey("ecdsa")
	if err != nil {
		return nil, nil, err
	}
	c, err := SelfSign(key, cn, years)
	return c, key, err
}

// SelfSign crée le certificat d'une autorité. Avec la clé et le nom d'une autre, il reconnaît tout ce qu'elle a signé.
func SelfSign(key crypto.Signer, cn string, years int) (*x509.Certificate, error) {
	return selfSign(caTemplate(cn, years), key)
}

func caTemplate(cn string, years int) *x509.Certificate {
	now := time.Now()
	return &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: cn},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.AddDate(years, 0, 0),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
}

func selfSign(t *x509.Certificate, key crypto.Signer) (*x509.Certificate, error) {
	der, err := x509.CreateCertificate(rand.Reader, t, t, key.Public(), key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// CrossSign rend l'autorité ca, avec la même clé et le même nom, signée par old : qui ne connaît que old reconnaît ainsi
// ce que ca signe, jusqu'à la fin de old.
func CrossSign(old *x509.Certificate, oldKey crypto.Signer, ca *x509.Certificate) (*x509.Certificate, error) {
	end := ca.NotAfter
	if old.NotAfter.Before(end) {
		end = old.NotAfter
	}
	t := &x509.Certificate{
		SerialNumber: serial(), RawSubject: ca.RawSubject, SubjectKeyId: ca.SubjectKeyId,
		NotBefore: ca.NotBefore, NotAfter: end,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: ca.KeyUsage,
	}
	der, err := x509.CreateCertificate(rand.Reader, t, old, ca.PublicKey, oldKey)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func Sign(ca *x509.Certificate, caKey crypto.Signer, pub crypto.PublicKey, domains []string, days int) (*x509.Certificate, error) {
	dns, ips := split(domains)
	now := time.Now()
	end := now.AddDate(0, 0, days)
	if end.After(ca.NotAfter) {
		end = ca.NotAfter
	}
	t := &x509.Certificate{
		SerialNumber: serial(), DNSNames: dns, IPAddresses: ips,
		NotBefore: now.Add(-5 * time.Minute), NotAfter: end,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if _, ok := pub.(*rsa.PublicKey); ok {
		t.KeyUsage |= x509.KeyUsageKeyEncipherment
	}
	if len(domains[0]) <= 64 {
		t.Subject.CommonName = domains[0]
		// OpenSSL prend un nom commun qui ressemble à une adresse pour un domaine, que l'autorité n'a pas le droit de signer.
		if len(ca.PermittedDNSDomains) > 0 && net.ParseIP(domains[0]) != nil {
			t.Subject.CommonName = "IP " + domains[0]
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, t, ca, pub, caKey)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// privateNets : adresses réservées aux réseaux internes.
var privateNets = func() (out []*net.IPNet) {
	for _, s := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"} {
		_, n, _ := net.ParseCIDR(s)
		out = append(out, n)
	}
	return
}()

// NewLimitedCA crée une autorité que les programmes n'acceptent que pour des sites web, sous ces domaines ou à une adresse IP
// privée. Volée, elle ne permet donc pas d'imiter le reste d'Internet, ni de signer un programme.
func NewLimitedCA(cn string, years int, domains []string) (*x509.Certificate, crypto.Signer, error) {
	key, err := NewKey("ecdsa")
	if err != nil {
		return nil, nil, err
	}
	t := caTemplate(cn, years)
	t.MaxPathLenZero = true // elle ne peut pas créer d'autre autorité
	t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	t.PermittedDNSDomainsCritical = true
	t.PermittedDNSDomains, t.PermittedIPRanges = domains, privateNets
	c, err := selfSign(t, key)
	return c, key, err
}

// Outside renvoie les noms que cette autorité n'a pas le droit de signer.
func Outside(ca *x509.Certificate, domains []string) (out []string) {
	for _, d := range domains {
		ok := false
		if ip := net.ParseIP(d); ip != nil {
			ok = len(ca.PermittedIPRanges) == 0
			for _, n := range ca.PermittedIPRanges {
				ok = ok || n.Contains(ip)
			}
		} else {
			ok = len(ca.PermittedDNSDomains) == 0
			for _, p := range ca.PermittedDNSDomains {
				ok = ok || strings.HasSuffix("."+strings.TrimPrefix(d, "*."), "."+strings.ToLower(strings.TrimPrefix(p, ".")))
			}
		}
		if !ok {
			out = append(out, d)
		}
	}
	return
}
