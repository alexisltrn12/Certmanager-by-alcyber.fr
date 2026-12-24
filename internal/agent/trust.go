package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net/url"
	"path/filepath"
	"slices"
	"strings"

	"certmanager/internal/pki"
	"certmanager/internal/proto"
)

const maxCAs = 20

// verifyPeer contrôle les certificats présentés par le serveur comme le ferait une connexion qui ne connaît que roots.
func verifyPeer(peer, roots []*x509.Certificate, name string) error {
	if len(peer) == 0 {
		return errors.New("aucun certificat présenté par le serveur")
	}
	o := x509.VerifyOptions{Roots: x509.NewCertPool(), Intermediates: x509.NewCertPool(), DNSName: name}
	for _, c := range roots {
		o.Roots.AddCert(c)
	}
	for _, c := range peer[1:] {
		o.Intermediates.AddCert(c)
	}
	_, err := peer[0].Verify(o)
	return err
}

// anchors renvoie les autorités du système qui ont validé la connexion.
func anchors(cs *tls.ConnectionState) []*x509.Certificate {
	var out []*x509.Certificate
	if cs == nil {
		return nil
	}
	for _, ch := range cs.VerifiedChains {
		if c := ch[len(ch)-1]; !slices.ContainsFunc(out, c.Equal) {
			out = append(out, c)
		}
	}
	return out
}

// trusted annonce les empreintes des autorités reconnues. Sans ca_pem, ce sont celles du système, et seules celles qui ont
// servi comptent : elles ne sont connues qu'après une première connexion.
func (c *Config) trusted() []string {
	list := anchors(c.tls)
	if c.CAPEM != "" {
		var err error
		if list, err = pki.ParseCerts([]byte(c.CAPEM)); err != nil {
			return nil
		}
	}
	var out []string
	for _, x := range list[:min(len(list), maxCAs)] {
		out = append(out, pki.SHA256(x))
	}
	return out
}

// trust ajoute la prochaine autorité du serveur et oublie les anciennes. La demande est arrivée sur une connexion vérifiée ;
// elle est refusée si l'agent ne reconnaissait plus, ensuite, le serveur auquel il est relié.
func (c *Config) trust(t *proto.Trust) error {
	if t == nil {
		return nil
	}
	var list []*x509.Certificate
	var err error
	if c.CAPEM == "" {
		list = anchors(c.tls)
	} else if list, err = pki.ParseCerts([]byte(c.CAPEM)); err != nil {
		return err
	}
	list = slices.DeleteFunc(list, func(x *x509.Certificate) bool { return slices.Contains(t.Drop, pki.SHA256(x)) })
	if t.Add != "" {
		more, err := pki.ParseCerts([]byte(t.Add))
		if err != nil {
			return err
		}
		for _, x := range more {
			if !x.IsCA || x.CheckSignatureFrom(x) != nil {
				return errors.New("le certificat reçu n'est pas une autorité")
			}
			if !slices.ContainsFunc(list, x.Equal) {
				list = append(list, x)
			}
		}
	}
	if len(list) > maxCAs {
		return errors.New("trop d'autorités reçues")
	}
	u, err := url.Parse(c.Server)
	if err != nil {
		return err
	}
	if c.tls == nil {
		return errors.New("connexion au serveur non vérifiée")
	}
	if err := verifyPeer(c.tls.PeerCertificates, list, u.Hostname()); err != nil {
		return fmt.Errorf("changement refusé, il couperait la liaison : %w", err)
	}
	// Relu avant d'écrire : le fichier a pu être modifié à la main depuis le démarrage.
	f, err := Load(c.dir)
	if err != nil {
		return err
	}
	if f.CAPEM != c.CAPEM || f.Server != c.Server || f.Secret != c.Secret {
		return errors.New("agent.json a été modifié : redémarrez le service")
	}
	f.CAPEM = pki.CertPEM(list...)
	if err := saveJSON(filepath.Join(c.dir, "agent.json"), f); err != nil {
		return err
	}
	c.CAPEM = f.CAPEM
	log.Printf("Autorités reconnues pour joindre le serveur : %d", len(list))
	return nil
}

// Relink redonne un accès à une machine déjà enrôlée, avec l'empreinte de la nouvelle autorité du serveur. Rien de ce que
// l'ancienne a signé n'est cru. Le nom, les réglages et les certificats installés sont gardés.
func Relink(dir, token, fingerprint string) error {
	c, err := Load(dir)
	if err != nil {
		return err
	}
	switch {
	case fingerprint != "":
		ca, err := fetchCA(c.Server, fingerprint)
		if err != nil {
			if c.CAPEM == "" {
				return fmt.Errorf("%w. Si cette machine passe par un proxy qui a son propre certificat, relancez la commande sans --ca-sha256", err)
			}
			return err
		}
		c.CAPEM = ca
	case c.CAPEM != "":
		return errors.New("--ca-sha256 est obligatoire")
	}
	cli, err := c.httpClient()
	if err != nil {
		return err
	}
	var resp proto.EnrollResponse
	if err := call(context.Background(), cli, c, "POST", "/agent/v1/relink", proto.RelinkRequest{Token: strings.TrimSpace(token), Version: proto.AgentVersion, Machine: thisMachine()}, &resp); err != nil {
		return err
	}
	if resp.Secret == "" {
		return errors.New("réponse du serveur incomplète")
	}
	c.Secret = resp.Secret
	if err := saveJSON(filepath.Join(dir, "agent.json"), c); err != nil {
		return err
	}
	fmt.Println("Machine reliée à nouveau.")
	return nil
}
