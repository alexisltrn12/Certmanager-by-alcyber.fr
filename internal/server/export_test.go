package server

import (
	"archive/zip"
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"certmanager/internal/pki"
)

const testPw = "mot de passe de test"

type testClient struct {
	t      *testing.T
	h      http.Handler
	cookie *http.Cookie
}

func newTest(t *testing.T) (*Server, *testClient) {
	t.Helper()
	s, err := New(&Config{Listen: ":8443", Hostnames: []string{"certs.exemple.fr"}, DataDir: t.TempDir(), Alerts: AlertConfig{Days: []int{30}}})
	if err != nil {
		t.Fatal(err)
	}
	s.store.Update(func(d *DB) error { d.AdminHash, d.MustChange = hashPassword(testPw), false; return nil })
	c := &testClient{t: t, h: s.routes()}
	if code, out := c.call("POST", "/api/login", map[string]any{"password": testPw}); code != 200 {
		t.Fatal(out)
	}
	// La double authentification est désormais exigée de tous, administrateur local compris. Pour les
	// tests qui ne la visent pas, on considère la session déjà passée par l'activation.
	s.passEnroll()
	return s, c
}

// passEnroll marque toutes les sessions ouvertes comme ayant déjà activé la double authentification.
func (s *Server) passEnroll() {
	s.auth.mu.Lock()
	defer s.auth.mu.Unlock()
	for k, x := range s.auth.sessions {
		x.enroll = false
		x.exp = x.seen.Add(sessionTTL)
		s.auth.sessions[k] = x
	}
}

func (c *testClient) call(method, path string, in any) (int, map[string]any) {
	c.t.Helper()
	b, _ := json.Marshal(in)
	r := httptest.NewRequest(method, path, bytes.NewReader(b))
	r.Header.Set("X-Certmanager", "1")
	if c.cookie != nil {
		r.AddCookie(c.cookie)
	}
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, r)
	for _, k := range w.Result().Cookies() {
		c.cookie = k
	}
	out := map[string]any{}
	json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func TestExport(t *testing.T) {
	s, c := newTest(t)
	ca, caKey, err := pki.NewCA("Test")
	if err != nil {
		t.Fatal(err)
	}
	key, _ := pki.NewKey("rsa2048")
	leaf, err := pki.Sign(ca, caKey, key.Public(), []string{"www.exemple.fr"}, 90)
	if err != nil {
		t.Fatal(err)
	}
	kp, _ := pki.KeyPEM(key)
	code, out := c.call("POST", "/api/certs/import", map[string]any{"name": "site", "pem": pki.CertPEM(leaf), "key": kp})
	if code != 200 {
		t.Fatal(out)
	}
	path := "/api/certs/" + out["id"].(string) + "/export"
	get := func(in map[string]any) []byte {
		t.Helper()
		in["confirm"] = testPw
		code, out := c.call("POST", path, in)
		if code != 200 {
			t.Fatal(in["format"], out)
		}
		b, err := base64.StdEncoding.DecodeString(out["data"].(string))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, f := range []string{"pfx", "pfx-legacy"} {
		b := get(map[string]any{"format": f, "password": "fichier123"})
		m, err := pki.ParsePFX(b, "fichier123")
		if err != nil || pki.SHA256(m.Leaf) != pki.SHA256(leaf) {
			t.Errorf("%s : %v", f, err)
		}
		if _, err := pki.ParsePFX(b, "autre"); err == nil {
			t.Errorf("%s lisible avec un autre mot de passe", f)
		}
	}
	if !strings.Contains(string(get(map[string]any{"format": "pem"})), kp) {
		t.Error("clé absente du PEM")
	}
	b := get(map[string]any{"format": "zip"})
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil || len(z.File) != 3 { // pas de chaîne : la racine n'est pas incluse
		t.Errorf("ZIP incorrect : %v", err)
	}

	for _, in := range []map[string]any{
		{"format": "pem"}, {"format": "pem", "confirm": "faux"}, {"format": "pfx", "password": "court", "confirm": testPw}, {"format": "x", "confirm": testPw},
	} {
		if code, out := c.call("POST", path, in); code == 200 || out["data"] != nil {
			t.Errorf("export accepté : %v", in)
		}
	}
	if code, _ := (&testClient{t: t, h: c.h}).call("POST", path, map[string]any{"format": "pem", "confirm": testPw}); code != 401 {
		t.Errorf("export sans session : %d", code)
	}
	n := 0
	for _, e := range s.store.View().Events {
		if strings.HasPrefix(e.Message, "Clé privée de site exportée") {
			n++
		}
	}
	if n != 4 {
		t.Errorf("%d exports journalisés au lieu de 4", n)
	}
	raw, _ := json.Marshal(func() any { _, o := c.call("GET", "/api/state", nil); return o }())
	if strings.Contains(string(raw), "PRIVATE KEY") {
		t.Error("l'état contient une clé privée")
	}
}

func TestPFXDefault(t *testing.T) {
	s, c := newTest(t)
	ca, caKey, _ := pki.NewCA("Test")
	key, _ := pki.NewKey("ecdsa")
	leaf, _ := pki.Sign(ca, caKey, key.Public(), []string{"www.exemple.fr"}, 90)
	kp, _ := pki.KeyPEM(key)
	_, out := c.call("POST", "/api/certs/import", map[string]any{"pem": pki.CertPEM(leaf), "key": kp})
	path := "/api/certs/" + out["id"].(string) + "/export"
	opens := func(in map[string]any, pw string) {
		t.Helper()
		in["format"], in["confirm"] = "pfx", testPw
		code, out := c.call("POST", path, in)
		if code != 200 {
			t.Fatal(out)
		}
		b, _ := base64.StdEncoding.DecodeString(out["data"].(string))
		if _, err := pki.ParsePFX(b, pw); err != nil {
			t.Errorf("%v : %v", in, err)
		}
	}
	refused := func(p string, in map[string]any) {
		t.Helper()
		if code, _ := c.call("POST", p, in); code == 200 {
			t.Errorf("accepté : %v", in)
		}
	}
	refused(path, map[string]any{"format": "pfx", "useDefault": true, "confirm": testPw}) // pas encore défini
	refused("/api/pfx-password", map[string]any{"password": "par-defaut-1"})
	refused("/api/pfx-password", map[string]any{"password": "court", "confirm": testPw})
	if code, out := c.call("POST", "/api/pfx-password", map[string]any{"password": "par-defaut-1", "confirm": testPw}); code != 200 {
		t.Fatal(out)
	}
	refused(path, map[string]any{"format": "pfx", "useDefault": true})
	opens(map[string]any{"useDefault": true}, "par-defaut-1")
	opens(map[string]any{"password": "ponctuel-1"}, "ponctuel-1")
	opens(map[string]any{"useDefault": true}, "par-defaut-1") // l'autre n'a rien changé
	opens(map[string]any{"password": "par-defaut-2", "saveDefault": true}, "par-defaut-2")
	opens(map[string]any{"useDefault": true}, "par-defaut-2")
	_, st := c.call("GET", "/api/state", nil)
	if st["pfxDefault"] != true || strings.Contains(string(must(json.Marshal(st)))+string(s.store.raw), "par-defaut-") {
		t.Error("mot de passe par défaut absent de l'état, ou visible en clair")
	}
	c.call("DELETE", "/api/pfx-password", nil)
	refused(path, map[string]any{"format": "pfx", "useDefault": true, "confirm": testPw})
}

// fakeSMTP accepte un message par connexion, avec STARTTLS et AUTH LOGIN comme Exchange.
func fakeSMTP(t *testing.T, cert tls.Certificate, implicit bool) (port int, got chan string) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	got = make(chan string, 10)
	conf := &tls.Config{Certificates: []tls.Certificate{cert}}
	serve := func(conn net.Conn) {
		defer conn.Close()
		if implicit {
			conn = tls.Server(conn, conf)
		}
		secure, r := implicit, bufio.NewReader(conn)
		say := func(s string) { io.WriteString(conn, s+"\r\n") }
		read := func() string { s, _ := r.ReadString('\n'); return strings.TrimSpace(s) }
		dec := func(s string) string { b, _ := base64.StdEncoding.DecodeString(s); return string(b) }
		say("220 test")
		for {
			switch l := read(); {
			case l == "":
				return
			case strings.HasPrefix(l, "EHLO") && secure:
				say("250-test\r\n250 AUTH LOGIN")
			case strings.HasPrefix(l, "EHLO"):
				say("250-test\r\n250 STARTTLS")
			case l == "STARTTLS":
				say("220 ok")
				conn = tls.Server(conn, conf)
				secure, r = true, bufio.NewReader(conn)
			case l == "AUTH LOGIN":
				say("334 VXNlcm5hbWU6")
				u := dec(read())
				say("334 UGFzc3dvcmQ6")
				if u != "robot" || dec(read()) != "secret-smtp" {
					say("535 non")
					continue
				}
				say("235 ok")
			case l == "DATA":
				say("354 ok")
				var b strings.Builder
				for {
					x, err := r.ReadString('\n')
					if err != nil || x == ".\r\n" {
						break
					}
					b.WriteString(x)
				}
				got <- b.String()
				say("250 ok")
			case l == "QUIT":
				say("221 ok")
				return
			default:
				say("250 ok")
			}
		}
	}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go serve(conn)
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, got
}

func TestMail(t *testing.T) {
	ca, caKey, _ := pki.NewCA("Autorité de test")
	key, _ := pki.NewKey("ecdsa")
	leaf, _ := pki.Sign(ca, caKey, key.Public(), []string{"localhost"}, 10)
	cert := tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key}
	for _, sec := range []string{"starttls", "tls"} {
		s, c := newTest(t)
		port, got := fakeSMTP(t, cert, sec == "tls")
		in := func(extra map[string]any) map[string]any {
			m := map[string]any{"host": "localhost", "port": port, "security": sec, "user": "robot", "password": "secret-smtp",
				"from": "Certmanager <certs@exemple.fr>", "to": "a@exemple.fr; b@exemple.fr", "ca": pki.CertPEM(ca)}
			for k, v := range extra {
				m[k] = v
			}
			return m
		}
		for _, x := range []map[string]any{{"ca": ""}, {"password": "faux"}, {"password": ""}, {"to": "pas une adresse"}, {"from": "a@b.fr\r\nBcc: x@y.fr"}, {"host": "https://x"}} {
			if code, _ := c.call("POST", "/api/mail", in(x)); code == 200 || s.store.View().Mail != nil {
				t.Fatalf("%s : réglage accepté : %v", sec, x)
			}
		}
		if code, out := c.call("POST", "/api/mail", in(nil)); code != 200 {
			t.Fatal(sec, out)
		}
		<-got
		if raw := string(s.store.raw); strings.Contains(raw, "secret-smtp") {
			t.Error("mot de passe SMTP en clair")
		}
		// Le mot de passe gardé ne sert que pour le même serveur.
		if code, out := c.call("POST", "/api/mail", in(map[string]any{"password": ""})); code != 200 {
			t.Fatal(out)
		}
		<-got
		if code, _ := c.call("POST", "/api/mail", in(map[string]any{"password": "", "host": "127.0.0.1"})); code == 200 {
			t.Error("mot de passe enregistré envoyé à un autre serveur")
		}
		if code, out := c.call("POST", "/api/notify", map[string]any{"topics": map[string]bool{"installed": true}, "days": []int{20, 5}}); code != 200 {
			t.Fatal(out)
		}
		if !slices.Equal(s.alertDays(), []int{20, 5}) {
			t.Error("rappels ignorés")
		}
		s.event("error", "Échec à corriger")
		s.success(nil, "%s installé sur %s", "Certificat", "SRV")
		for _, want := range []string{"Échec à corriger", "Certificat installé sur SRV"} {
			if err := s.notify(<-s.notifyCh); err != nil {
				t.Fatal(err)
			}
			_, body, _ := strings.Cut(<-got, "\r\n\r\n")
			if b, _ := io.ReadAll(quotedprintable.NewReader(strings.NewReader(body))); !strings.Contains(string(b), want) {
				t.Errorf("message inattendu : %s", b)
			}
		}
		if _, out := c.call("GET", "/api/state", nil); out["mail"] == nil || strings.Contains(string(must(json.Marshal(out))), "passEnc") {
			t.Error("état incorrect")
		}
		c.call("DELETE", "/api/mail", nil)
		if s.alertsConfigured() {
			t.Error("e-mail encore actif")
		}
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

func TestCleanCA(t *testing.T) {
	ca, key, _ := pki.NewCA("Test")
	kp, _ := pki.KeyPEM(key)
	out, err := cleanCA(kp + pki.CertPEM(ca))
	if b, rest := pem.Decode([]byte(out)); err != nil || b == nil || b.Type != "CERTIFICATE" || len(rest) != 0 {
		t.Error("la clé privée doit être écartée")
	}
}

func TestLDAPRefusals(t *testing.T) {
	s, c := newTest(t)
	base := map[string]any{"kind": "ad", "host": "127.0.0.1", "port": 1, "security": "ldaps", "baseDn": "DC=exemple,DC=fr", "bindUser": "lecture",
		"bindPassword": "x", "group": "Admins", "confirm": testPw}
	for _, x := range []map[string]any{{"group": ""}, {"confirm": "faux"}, {"bindUser": ""}, {"baseDn": "exemple.fr"}, {"security": ""}, {}} {
		in := map[string]any{}
		for k, v := range base {
			in[k] = v
		}
		for k, v := range x {
			in[k] = v
		}
		if code, _ := c.call("POST", "/api/ldap", in); code == 200 || s.store.View().LDAP != nil {
			t.Errorf("réglage accepté : %v", x)
		}
	}
	// Annuaire en panne : le compte local entre toujours, même après de nombreux essais.
	s.store.Update(func(d *DB) error {
		d.LDAP = &LDAPSettings{Kind: "ad", Host: "127.0.0.1", Port: 1, Security: "none"}
		return nil
	})
	for range maxFailures + 1 {
		if code, _ := c.call("POST", "/api/login", map[string]any{"login": "alice", "password": "x"}); code != 502 {
			t.Fatalf("code %d", code)
		}
	}
	if code, _ := c.call("POST", "/api/login", map[string]any{"password": testPw}); code != 200 {
		t.Error("compte local bloqué par la panne de l'annuaire")
	}
}
