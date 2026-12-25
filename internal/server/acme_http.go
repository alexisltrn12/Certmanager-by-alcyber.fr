package server

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// Une autorité ajoutée depuis l'interface a une adresse libre, et ses réponses donnent d'autres adresses à appeler.
// Sans contrôle, un compte administrateur volé pourrait s'en servir pour sonder le réseau interne depuis ce serveur.
// Chaque connexion doit donc être en HTTPS et mener à une adresse publique. Une autorité interne se déclare dans server.json.

// notPublic complète les tests de netip : réseaux partagés, réservés, ou qui contiennent une autre adresse IPv4.
var notPublic = func() (out []netip.Prefix) {
	for _, p := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
		"::/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "fec0::/10"} {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

func publicAddr(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, p := range notPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// Remplacée dans les tests, où la fausse autorité est sur cette machine.
var acmeAddrAllowed = publicAddr

func errNotPublic(host string) error {
	return fmt.Errorf("%s n'est pas une adresse publique. Une autorité de votre réseau se déclare dans server.json", host)
}

type publicTransport struct{ direct, proxied *http.Transport }

func newPublicClient() *http.Client {
	base := http.DefaultTransport.(*http.Transport).Clone()
	base.Proxy = nil
	direct, proxied := base, base.Clone()
	proxied.Proxy = http.ProxyFromEnvironment
	// Contrôlée au moment de la connexion, l'adresse ne peut plus changer entre le contrôle et l'appel.
	direct.DialContext = (&net.Dialer{Timeout: 15 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return err
		}
		if !acmeAddrAllowed(ap.Addr()) {
			return errNotPublic(ap.Addr().String())
		}
		return nil
	}}).DialContext
	return &http.Client{Timeout: 60 * time.Second, Transport: &publicTransport{direct, proxied}}
}

func (t *publicTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" {
		return nil, errors.New("l'autorité donne une adresse sans HTTPS")
	}
	tr := t.direct
	if p, err := http.ProxyFromEnvironment(r); err != nil {
		return nil, err
	} else if p != nil {
		// Le proxy choisit l'adresse finale : on refuse au moins ce qui désigne clairement une machine interne.
		host := strings.ToLower(strings.TrimSuffix(r.URL.Hostname(), "."))
		if a, err := netip.ParseAddr(host); err == nil && !acmeAddrAllowed(a) || err != nil && !strings.Contains(host, ".") || strings.HasSuffix(host, ".localhost") {
			return nil, errNotPublic(host)
		}
		tr = t.proxied
	}
	resp, err := tr.RoundTrip(r)
	if err == nil {
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.LimitReader(resp.Body, 4<<20), resp.Body}
	}
	return resp, err
}

// directoryURL contrôle une adresse ACME saisie dans l'interface.
func directoryURL(s string) (string, error) {
	s = strings.TrimSpace(s)
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || len(s) > 500 {
		return "", bad("indiquez l'adresse ACME donnée par votre autorité. Elle commence par https://")
	}
	return s, nil
}
