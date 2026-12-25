package server

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestPublicAddr(t *testing.T) {
	for a, want := range map[string]bool{
		"172.65.32.248": true, "8.8.8.8": true, "2606:4700:60::1": true, "2001:4860:4860::8888": true, "::ffff:8.8.8.8": true,
		"127.0.0.1": false, "10.0.0.1": false, "172.16.0.1": false, "192.168.1.1": false, "169.254.169.254": false, "100.64.0.1": false, "0.0.0.0": false,
		"255.255.255.255": false, "224.0.0.1": false, "::1": false, "::": false, "fe80::1%eth0": false, "fd00::1": false,
		"::ffff:192.168.1.1": false, "64:ff9b::7f00:1": false, "2002:7f00:1::": false,
	} {
		if publicAddr(netip.MustParseAddr(a)) != want {
			t.Error(a)
		}
	}
}

func TestDirectoryURL(t *testing.T) {
	for u, want := range map[string]bool{
		" https://acme.zerossl.com/v2/DV90 ": true, "https://acme.exemple.fr:8443/dir?x=1": true,
		"http://acme.exemple.fr/": false, "acme.exemple.fr": false, "https://": false, "https://moi:secret@acme.exemple.fr/": false, "file:///etc/passwd": false, "": false,
	} {
		if _, err := directoryURL(u); (err == nil) != want {
			t.Error(u, err)
		}
	}
}

// Une source de l'interface ne doit pas servir à atteindre une machine du réseau interne, même par une redirection.
func TestPublicClient(t *testing.T) {
	inside := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/loin":
			http.Redirect(w, r, "https://localhost:1/", http.StatusFound)
		case "/clair":
			http.Redirect(w, r, "http://exemple.fr/", http.StatusFound)
		default:
			inside = true
			io.WriteString(w, "ok")
		}
	}))
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	cli := newPublicClient()
	cli.Transport.(*publicTransport).direct.TLSClientConfig = &tls.Config{RootCAs: pool}
	refused := func(url, why string) {
		t.Helper()
		resp, err := cli.Get(url)
		if err == nil {
			resp.Body.Close()
		}
		if err == nil || !strings.Contains(err.Error(), why) {
			t.Error(url, err)
		}
	}
	refused(srv.URL, "n'est pas une adresse publique")
	refused(strings.Replace(srv.URL, "127.0.0.1", "localhost", 1), "n'est pas une adresse publique")
	if inside {
		t.Fatal("machine interne atteinte")
	}

	n := 0 // la première connexion passe, comme vers une autorité publique
	acmeAddrAllowed = func(netip.Addr) bool { n++; return n == 1 }
	defer func() { acmeAddrAllowed = publicAddr }()
	refused(srv.URL+"/loin", "n'est pas une adresse publique")
	refused(srv.URL+"/clair", "sans HTTPS")

	s, c := newTest(t)
	acmeAddrAllowed = publicAddr
	fakeIONOS(t)
	in := map[string]any{"name": "Autre", "email": "a@exemple.fr", "provider": "ionos", "token": "prefixe.secret", "directory": srv.URL}
	if code, out := c.call("POST", "/api/sources", in); code == 200 || !strings.Contains(out["error"].(string), "n'est pas une adresse publique") {
		t.Error(code, out)
	}
	in["eabKid"] = "identifiant"
	if code, _ := c.call("POST", "/api/sources", in); code == 200 {
		t.Error("EAB incomplet accepté")
	}
	if db := s.store.View(); len(db.Issuers) != 0 || len(db.ACMEKeys) != 0 || s.issuer("Autre") != nil {
		t.Error("un ajout refusé a laissé une trace")
	}
	// Retaper l'adresse d'essai de Let's Encrypt doit donner une source marquée « essai ».
	in["directory"] = letsEncryptStaging
	delete(in, "eabKid")
	if code, out := c.call("POST", "/api/sources", in); code != 200 {
		t.Fatal(out)
	}
	if m := s.store.View().Issuers[0]; !m.Staging || m.Directory != "" {
		t.Errorf("%+v", m)
	}
}
