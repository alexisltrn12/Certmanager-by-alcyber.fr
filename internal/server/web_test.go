package server

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"certmanager/internal/pki"
)

// Aucun test n'interroge le vrai DNS : seuls les noms commençant par « inconnu » n'existent pas.
func init() {
	lookupHost = func(_ context.Context, name string) ([]string, error) {
		switch {
		case strings.HasPrefix(name, "inconnu"):
			return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
		case strings.HasPrefix(name, "panne"):
			return nil, &net.DNSError{Err: "timeout", Name: name, IsTimeout: true}
		}
		return []string{"192.0.2.1"}, nil
	}
}

func TestUnknownNames(t *testing.T) {
	got := unknownNames(context.Background(), []string{"www.exemple.fr", "inconnu.exemple.fr", "*.inconnu.fr", "192.0.2.9", "panne.exemple.fr", "inconnu"})
	if !slices.Equal(got, []string{"inconnu.exemple.fr", "inconnu"}) {
		t.Error(got)
	}
}

// issue signe un certificat et le donne au serveur comme version courante.
func (s *Server) testVersion(t *testing.T, id string, names ...string) *x509.Certificate {
	t.Helper()
	ca, caKey, _ := pki.NewCA("Test")
	key, _ := pki.NewKey("ecdsa")
	leaf, err := pki.Sign(ca, caKey, key.Public(), names, 90)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.addVersion(nil, id, []*x509.Certificate{leaf, ca}, key, names); err != nil {
		t.Fatal(err)
	}
	return leaf
}

func TestWebAddress(t *testing.T) {
	s, c := newTest(t)
	addTestCert(t, c, "certs.exemple.fr")
	addTestCert(t, c, "autre.exemple.fr")
	id := map[string]string{}
	for _, x := range s.store.View().Certificates {
		id[x.Name] = x.ID
	}
	good := id["certs.exemple.fr"]
	for want, in := range map[string]map[string]any{
		"nom complet": {"name": "*.exemple.fr", "certId": good, "port": 443},
		"1 et 65535":  {"name": "certs.exemple.fr", "certId": good, "port": 0},
		"une source":  {"name": "certs.exemple.fr", "issuer": "absente", "port": 443},
		"":            {"name": "certs.exemple.fr", "certId": id["autre.exemple.fr"], "port": 443}, // ne couvre pas ce nom
	} {
		if code, out := c.call("POST", "/api/web", in); code != 400 || !strings.Contains(out["error"].(string), want) {
			t.Errorf("%q : %d %v", want, code, out)
		}
	}

	// Un nom inconnu du DNS n'est enregistré qu'après confirmation.
	addTestCert(t, c, "inconnu.exemple.fr")
	for _, x := range s.store.View().Certificates {
		id[x.Name] = x.ID
	}
	in := map[string]any{"name": "inconnu.exemple.fr", "certId": id["inconnu.exemple.fr"], "port": 8443}
	if code, out := c.call("POST", "/api/web", in); code != 200 || out["unknown"] == nil || s.store.View().Web != nil {
		t.Fatal(code, out)
	}
	in["force"] = true
	if code, out := c.call("POST", "/api/web", in); code != 200 || out["url"] != "https://inconnu.exemple.fr:8443" {
		t.Fatal(code, out)
	}

	if code, out := c.call("POST", "/api/web", map[string]any{"name": "Certs.Exemple.fr", "certId": good, "port": 443}); code != 200 || out["url"] != "https://certs.exemple.fr" {
		t.Fatal(code, out)
	}
	if u := s.interfaceURL(); u != "https://certs.exemple.fr" {
		t.Error(u)
	}
	if u := s.publicURL(); !strings.HasSuffix(u, ":8443") {
		t.Error("l'adresse des agents a changé :", u)
	}

	// Le certificat de l'interface ne se supprime pas tant qu'il sert.
	if code, _ := c.call("DELETE", "/api/certs/"+good, nil); code != 400 {
		t.Error("certificat de l'interface supprimé")
	}

	// certs.exemple.fr est aussi le nom que les agents utilisent : eux seuls n'annoncent pas d'ALPN.
	leaf := func(name string, alpn ...string) string {
		t.Helper()
		x, err := s.certFor(&tls.ClientHelloInfo{ServerName: name, SupportedProtos: alpn})
		if err != nil {
			t.Fatal(err)
		}
		cert, _ := x509.ParseCertificate(x.Certificate[0])
		return cert.Issuer.CommonName
	}
	internal := leaf("")
	if leaf("certs.exemple.fr", "h2", "http/1.1") != "Test" || leaf("CERTS.exemple.fr", "http/1.1") != "Test" {
		t.Error("le navigateur ne reçoit pas le certificat choisi")
	}
	for _, x := range [][]string{{"certs.exemple.fr"}, {"192.0.2.1"}, {""}, {"", "h2"}, {"autre.exemple.fr", "h2"}} {
		if got := leaf(x[0], x[1:]...); got != internal || got == "Test" {
			t.Errorf("%v : %s", x, got)
		}
	}
	// Un nom que les agents n'utilisent pas est servi à tous.
	s.cfg.Hostnames = []string{"agents.exemple.fr"}
	s.cfg.PublicURL = "https://agents.exemple.fr:8443"
	if leaf("certs.exemple.fr") != "Test" {
		t.Error("certificat interne sur le nom de l'interface")
	}

	// Un renouvellement est servi sans rien redémarrer.
	renewed := s.testVersion(t, good, "certs.exemple.fr")
	if x, _ := s.certFor(&tls.ClientHelloInfo{ServerName: "certs.exemple.fr"}); !slices.Equal(x.Certificate[0], renewed.Raw) {
		t.Error("l'ancien certificat est encore servi")
	}

	if code, _ := c.call("DELETE", "/api/web", nil); code != 200 || s.store.View().Web != nil {
		t.Error("adresse non retirée")
	}
	if leaf("certs.exemple.fr", "h2") != internal || !strings.HasSuffix(s.interfaceURL(), ":8443") {
		t.Error("l'adresse retirée sert encore")
	}
}

// Sur le port HTTPS, http:// est renvoyé vers https:// et le TLS passe sans changement.
func TestPlainHTTP(t *testing.T) {
	s, _ := newTest(t)
	s.store.Update(func(d *DB) error { d.Web = &WebSettings{Name: "certs.exemple.fr", Port: 443}; return nil })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }),
		TLSConfig: &tls.Config{GetCertificate: s.certFor}, ReadHeaderTimeout: 5 * time.Second}
	go srv.ServeTLS(plainListener{ln, s.secureURL}, "", "")
	defer srv.Close()

	send := func(raw string) *http.Response {
		t.Helper()
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(c, raw)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatalf("%q : %v", raw, err)
		}
		return resp
	}
	for _, x := range []struct {
		raw, to string
		code    int
	}{
		{"GET /a?b=1 HTTP/1.1\r\nHost: 192.0.2.1:8443\r\n\r\n", "https://192.0.2.1:8443/a?b=1", 307},
		{"GET / HTTP/1.1\r\nHost: certs.exemple.fr\r\n\r\n", "https://certs.exemple.fr/", 307},
		{"HEAD / HTTP/1.1\r\nHost: [2001:db8::1]:8443\r\n\r\n", "https://[2001:db8::1]:8443/", 307},
		{"POST /api/login HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n{}", "", 400},
		{"GET / HTTP/1.1\r\nHost: a/b@c\r\n\r\n", "", 400},
	} {
		if r := send(x.raw); r.StatusCode != x.code || r.Header.Get("Location") != x.to {
			t.Errorf("%q : %d %q", x.raw, r.StatusCode, r.Header.Get("Location"))
		}
	}

	cli := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true}, Timeout: 5 * time.Second}
	defer cli.CloseIdleConnections()
	r, err := cli.Get("https://" + ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != 200 || r.ProtoMajor != 2 {
		t.Error(r.Status, r.Proto)
	}
}

// Un nom mal écrit est signalé avant de solliciter l'autorité.
func TestIssueUnknownName(t *testing.T) {
	s, c := newTest(t)
	ca, err := s.newLocalCA(IssuerConfig{Name: "interne", Days: 90, CACert: filepath.Join(t.TempDir(), "ca.crt"), CAKey: filepath.Join(t.TempDir(), "ca.key")})
	if err != nil {
		t.Fatal(err)
	}
	s.setIssuer("interne", ca)
	in := map[string]any{"name": "Site", "domains": []string{"www.exemple.fr", "inconnu.exemple.fr"}, "issuer": "interne", "keyType": "ecdsa"}
	if code, out := c.call("POST", "/api/certs/issue", in); code != 200 || len(out["unknown"].([]any)) != 1 || len(s.store.View().Certificates) != 0 {
		t.Fatal(code, out)
	}
	in["force"] = true
	code, out := c.call("POST", "/api/certs/issue", in)
	if s.wg.Wait(); code != 200 || out["id"] == nil {
		t.Fatal(code, out)
	}
	if x := s.store.View().Certificates[out["id"].(string)]; x.Current() == nil {
		t.Error(x.LastError)
	} else if c := cv(t, c, x.ID); c["canRevoke"] != false {
		t.Error("une autorité interne sans liste de révocation ne peut rien annuler")
	}
}

func cv(t *testing.T, c *testClient, id string) map[string]any {
	t.Helper()
	_, out := c.call("GET", "/api/state", nil)
	for _, x := range out["certs"].([]any) {
		if x := x.(map[string]any); x["id"] == id {
			return x
		}
	}
	t.Fatal("certificat absent")
	return nil
}

var errAuthority = errors.New("refus de l'autorité")

func samePublic(leaf *x509.Certificate, k any) bool {
	p, ok := k.(*ecdsa.PrivateKey)
	return ok && p.PublicKey.Equal(leaf.PublicKey)
}

// Dans app.js, une seconde fonction du même nom remplace la première sans erreur : en 1.24.0,
// le bouton « Mettre à jour » de chaque serveur avait disparu ainsi.
func TestUniqueFunctionNames(t *testing.T) {
	b, err := webFS.ReadFile("web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^(?:async )?function\*? *([\w$]+)`).FindAllStringSubmatch(string(b), -1) {
		if seen[m[1]] {
			t.Errorf("deux fonctions %s dans app.js", m[1])
		}
		seen[m[1]] = true
	}
	if len(seen) < 50 {
		t.Errorf("%d fonctions trouvées : la recherche ne lit plus app.js", len(seen))
	}
}
