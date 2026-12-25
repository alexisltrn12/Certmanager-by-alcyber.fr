package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"certmanager/internal/pki"

	"golang.org/x/crypto/acme"
)

// Issuer obtient un certificat pour une clé et des domaines.
// Pour ajouter une source : implémenter cette interface et la déclarer dans newIssuer.
type Issuer interface {
	Issue(ctx context.Context, key crypto.Signer, csrDER []byte, domains []string) ([]*x509.Certificate, error)
}

func (s *Server) newIssuer(c IssuerConfig) (Issuer, error) {
	switch c.Type {
	case "acme":
		return &acmeIssuer{cfg: c, srv: s, dns: hookDNS{c.DNSHook}}, nil
	case "command":
		return &commandIssuer{cfg: c}, nil
	case "local_ca":
		return s.newLocalCA(c)
	}
	return nil, fmt.Errorf("type de source inconnu : %s", c.Type)
}

// ---- Autorité locale ----

type localCA struct {
	cert *x509.Certificate
	key  crypto.Signer
	days int
}

func (s *Server) newLocalCA(c IssuerConfig) (*localCA, error) {
	certB, err1 := os.ReadFile(c.CACert)
	keyB, err2 := os.ReadFile(c.CAKey)
	if errors.Is(err1, os.ErrNotExist) && errors.Is(err2, os.ErrNotExist) {
		cert, key, err := pki.NewCA(c.Name)
		if err != nil {
			return nil, err
		}
		if err := s.store.writeCAKey(c.CAKey, key); err != nil {
			return nil, err
		}
		if err := WriteFileAtomic(c.CACert, []byte(pki.CertPEM(cert)), 0o644); err != nil {
			return nil, err
		}
		return &localCA{cert, key, c.Days}, nil
	}
	if err := errors.Join(err1, err2); err != nil {
		return nil, err
	}
	certs, err := pki.ParseCerts(certB)
	if err != nil {
		return nil, err
	}
	keyB, sealed, err := s.store.openCAKey(keyB)
	if err != nil {
		return nil, fmt.Errorf("%s : %w", c.CAKey, err)
	}
	key, err := pki.ParseKey(keyB)
	if err != nil {
		return nil, err
	}
	if !certs[0].IsCA {
		return nil, fmt.Errorf("%s n'est pas un certificat d'autorité", c.CACert)
	}
	if _, err := pki.Assemble(certs[:1], key); err != nil {
		return nil, err
	}
	if !sealed { // contrôlée ci-dessus : on ne chiffre qu'une clé qui fonctionne
		s.protectCAKey(c.Name, c.CAKey, keyB)
	}
	return &localCA{certs[0], key, c.Days}, nil
}

func (l *localCA) Issue(_ context.Context, key crypto.Signer, _ []byte, domains []string) ([]*x509.Certificate, error) {
	c, err := pki.Sign(l.cert, l.key, key.Public(), domains, l.days)
	if err != nil {
		return nil, err
	}
	return []*x509.Certificate{c, l.cert}, nil
}

// ---- Commande externe (AD CS, Vault, API d'un fournisseur…) ----
// La CSR arrive en PEM sur l'entrée standard, le certificat et sa chaîne sont
// attendus en PEM sur la sortie standard.

type commandIssuer struct{ cfg IssuerConfig }

func (c *commandIssuer) Issue(ctx context.Context, _ crypto.Signer, csr []byte, domains []string) ([]*x509.Certificate, error) {
	out, err := runCommand(ctx, c.cfg.Command, nil, pki.CSRPEM(csr), "CERT_DOMAINS="+strings.Join(domains, ","))
	if err != nil {
		return nil, err
	}
	return pki.ParseCerts(out)
}

func runCommand(ctx context.Context, argv, extra []string, stdin string, env ...string) ([]byte, error) {
	args := append(append([]string{}, argv[1:]...), extra...)
	cmd := exec.CommandContext(ctx, argv[0], args...)
	cmd.WaitDelay = 5 * time.Second
	cmd.Stdin = strings.NewReader(stdin)
	cmd.Env = append(os.Environ(), env...)
	var out, serr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &serr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(serr.String())
		if len(msg) > 800 {
			msg = msg[len(msg)-800:]
		}
		return nil, fmt.Errorf("la commande %s a échoué (%v) : %s", argv[0], err, msg)
	}
	return out.Bytes(), nil
}

// ---- ACME (Let's Encrypt, ZeroSSL, step-ca…) ----

type acmeIssuer struct {
	cfg IssuerConfig
	srv *Server
	dns dnsProvider
	// Attendre que les serveurs DNS du domaine donnent la preuve, au-delà du délai fixe.
	watchDNS bool
	http     *http.Client // vide : celui de la bibliothèque
	mu       sync.Mutex
	cli      *acme.Client
}

func (a *acmeIssuer) client(ctx context.Context) (*acme.Client, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cli != nil {
		return a.cli, nil
	}
	label := sealKey + a.cfg.Name
	var key crypto.Signer
	known := false
	if enc := a.srv.store.View().ACMEKeys[a.cfg.Name]; enc != "" {
		p, err := a.srv.store.Unseal(enc, label)
		if err != nil {
			return nil, err
		}
		if key, err = pki.ParseKey([]byte(p)); err != nil {
			return nil, err
		}
		known = true
	} else {
		var err error
		if key, err = pki.NewKey("ecdsa"); err != nil {
			return nil, err
		}
		p, err := pki.KeyPEM(key)
		if err != nil {
			return nil, err
		}
		if err := a.srv.store.Update(func(d *DB) error {
			d.ACMEKeys[a.cfg.Name] = a.srv.store.Seal(p, label)
			return nil
		}); err != nil {
			return nil, err
		}
	}
	cli := &acme.Client{Key: key.(*ecdsa.PrivateKey), DirectoryURL: a.cfg.Directory, UserAgent: "certmanager", HTTPClient: a.http}
	if a.cfg.CAFile != "" {
		b, err := os.ReadFile(a.cfg.CAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(b) {
			return nil, fmt.Errorf("aucun certificat dans %s", a.cfg.CAFile)
		}
		cli.HTTPClient = &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{RootCAs: pool}}}
	}
	// Certaines autorités n'acceptent les codes EAB qu'une fois : un compte déjà ouvert se retrouve par sa clé.
	if known && a.cfg.EABKid != "" {
		if acct, err := cli.GetReg(ctx, ""); err == nil {
			cli.KID = acme.KeyID(acct.URI)
			a.cli = cli
			return cli, nil
		}
	}
	acct := &acme.Account{}
	if a.cfg.Email != "" {
		acct.Contact = []string{"mailto:" + a.cfg.Email}
	}
	if a.cfg.EABKid != "" {
		h, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(a.cfg.EABHmac, "="))
		if err != nil {
			return nil, errors.New("eab_hmac doit être encodé en base64url")
		}
		acct.ExternalAccountBinding = &acme.ExternalAccountBinding{KID: a.cfg.EABKid, Key: h}
	}
	if _, err := cli.Register(ctx, acct, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, fmt.Errorf("compte ACME : %w", err)
	}
	a.cli = cli
	return cli, nil
}

func (a *acmeIssuer) Issue(ctx context.Context, _ crypto.Signer, csr []byte, domains []string) ([]*x509.Certificate, error) {
	cli, err := a.client(ctx)
	if err != nil {
		return nil, err
	}
	order, err := cli.AuthorizeOrder(ctx, acme.DomainIDs(domains...))
	if err != nil {
		return nil, fmt.Errorf("commande ACME : %w", err)
	}
	if err := a.authorizeAll(ctx, cli, order.AuthzURLs); err != nil {
		return nil, err
	}
	uri := order.URI
	if order, err = cli.WaitOrder(ctx, uri); err != nil {
		return nil, fmt.Errorf("commande ACME : %w", err)
	}
	order.URI = uri // toutes les autorités ne la répètent pas dans leurs réponses
	ders, _, err := cli.CreateCertFromOrder(ctx, order, csr, true)
	if err != nil {
		return nil, fmt.Errorf("émission ACME : %w", err)
	}
	var out []*x509.Certificate
	for _, d := range ders {
		c, err := x509.ParseCertificate(d)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// authorizeAll publie toutes les preuves, puis demande toutes les validations.
// L'ordre compte : *.exemple.fr et exemple.fr partagent le même nom DNS, et les
// valider l'un après l'autre ferait relire à l'autorité une valeur en cache.
func (a *acmeIssuer) authorizeAll(ctx context.Context, cli *acme.Client, urls []string) error {
	type pending struct {
		dom, uri string
		ch       *acme.Challenge
	}
	var todo []pending
	for _, u := range urls {
		z, err := cli.GetAuthorization(ctx, u)
		if err != nil {
			return err
		}
		if z.Status == acme.StatusValid {
			continue
		}
		p := pending{dom: z.Identifier.Value, uri: z.URI}
		for _, c := range z.Challenges {
			if c.Type == a.cfg.Challenge {
				p.ch = c
			}
		}
		if p.ch == nil {
			return fmt.Errorf("%s : l'autorité ne propose pas la validation %s (un domaine générique exige dns-01)", p.dom, a.cfg.Challenge)
		}
		todo = append(todo, p)
	}
	if len(todo) == 0 {
		return nil
	}
	proofs := map[string][]string{}
	for _, p := range todo {
		if p.ch.Type == "http-01" {
			resp, err := cli.HTTP01ChallengeResponse(p.ch.Token)
			if err != nil {
				return err
			}
			path := cli.HTTP01ChallengePath(p.ch.Token)
			a.srv.challenges.Store(path, resp)
			defer a.srv.challenges.Delete(path)
			continue
		}
		val, err := cli.DNS01ChallengeRecord(p.ch.Token)
		if err != nil {
			return err
		}
		fqdn := "_acme-challenge." + p.dom
		cleanup, err := a.dns.Present(ctx, fqdn, val)
		if err != nil {
			return err
		}
		proofs[fqdn] = append(proofs[fqdn], val)
		defer func() {
			// Le nettoyage doit se faire même si la demande a expiré.
			c, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
			defer cancel()
			if err := cleanup(c); err != nil {
				a.srv.event("warn", "Enregistrement DNS %s non supprimé : %v", fqdn, err)
			}
		}()
	}
	if a.cfg.Challenge == "dns-01" {
		select {
		case <-time.After(time.Duration(a.cfg.DNSWait) * time.Second):
		case <-ctx.Done():
			return ctx.Err()
		}
		if a.watchDNS {
			if err := waitDNS(ctx, proofs, dnsVisible, dnsMaxWait, dnsBlindWait, dnsPause); err != nil {
				return err
			}
		}
	}
	for _, p := range todo {
		if _, err := cli.Accept(ctx, p.ch); err != nil {
			return fmt.Errorf("%s : %w", p.dom, err)
		}
	}
	for _, p := range todo {
		if _, err := cli.WaitAuthorization(ctx, p.uri); err != nil {
			return fmt.Errorf("validation de %s refusée : %w", p.dom, err)
		}
	}
	return nil
}
