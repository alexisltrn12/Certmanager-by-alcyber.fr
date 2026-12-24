package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"certmanager/internal/pki"
)

// fakeSIEM lit des lignes, puis ferme la connexion quand l'expéditeur a fini. mute : il ne la ferme pas.
func fakeSIEM(t *testing.T, addr string, conf *tls.Config, mute bool) (int, chan string, func()) {
	t.Helper()
	var l net.Listener
	var err error
	for range 20 { // le port d'un récepteur arrêté peut rester occupé un instant
		if l, err = net.Listen("tcp", addr); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	got, stop := make(chan string, 5000), make(chan struct{})
	t.Cleanup(func() { l.Close(); close(stop) })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if conf != nil {
					c = tls.Server(c, conf)
				}
				r := bufio.NewScanner(c)
				for r.Scan() {
					got <- r.Text()
				}
				if mute {
					<-stop
				}
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, got, func() { l.Close() }
}

func next(t *testing.T, got chan string) string {
	t.Helper()
	select {
	case m := <-got:
		return m
	case <-time.After(5 * time.Second):
		t.Fatal("rien reçu")
		return ""
	}
}

func payload(t *testing.T, line string) map[string]string {
	t.Helper()
	m := map[string]string{}
	if err := json.Unmarshal([]byte(line[strings.Index(line, "{"):]), &m); err != nil {
		t.Fatalf("%s : %v", line, err)
	}
	return m
}

func siemInput(port int) map[string]any {
	return map[string]any{"host": "127.0.0.1", "port": port, "proto": "tcp", "format": "json", "header": "rfc3164", "framing": "lf"}
}

func TestSIEM(t *testing.T) {
	s, c := newTest(t)
	port, got, stop := fakeSIEM(t, "127.0.0.1:0", nil, false)
	code, out := c.call("POST", "/api/siem", siemInput(port))
	if code != 200 || out["confirmed"] != true {
		t.Fatal(out)
	}
	line := next(t, got)
	if !regexp.MustCompile(`^<110>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d certs\.exemple\.fr certmanager: \{`).MatchString(line) || payload(t, line)["event"] != "siem.test" {
		t.Error("événement d'essai incorrect", line)
	}
	// L'historique n'est pas envoyé : le premier événement est le réglage lui-même, avec son auteur.
	if m := payload(t, next(t, got)); m["event"] != "siem.changed" || m["user"] != "admin" || m["srcip"] == "" || m["id"] == "" || m["level"] != "warn" {
		t.Error(m)
	}

	send := func() error { _, err := s.siemSend(context.Background()); return err }
	s.event("warn", "Connexion refusée pour %q depuis %s", "x\n<13>faux", "203.0.113.9")
	if err := send(); err != nil {
		t.Fatal(err)
	}
	if m := payload(t, next(t, got)); m["event"] != "login.refused" || m["user"] != "x <13>faux" || m["srcip"] != "203.0.113.9" {
		t.Error(m)
	}

	// Panne : rien n'est perdu, même au-delà de ce que garde la base, et l'ordre est respecté.
	stop()
	for i := range 450 {
		line, _ := json.Marshal(auditLine{Event: Event{At: time.Now(), Level: "info", Message: fmt.Sprint("n", i)}})
		s.audit.Write(append(line, '\n'))
	}
	if send() == nil {
		t.Fatal("panne non vue")
	}
	if v := s.siemView(s.store.View()); v.Error == "" || v.Since == nil || v.Waiting != 450 {
		t.Errorf("%+v", v)
	}
	s.siem.since = time.Now().Add(-time.Hour)
	send()
	send()
	alerts := 0
	for _, e := range s.store.View().Events {
		if strings.HasPrefix(e.Message, "Le SIEM 127.0.0.1 ne reçoit plus") {
			alerts++
		}
	}
	if alerts != 1 {
		t.Errorf("%d alertes de panne", alerts)
	}
	_, got, _ = fakeSIEM(t, fmt.Sprint("127.0.0.1:", port), nil, false)
	s.siemFlushAll(t)
	for i := range 450 {
		if m := payload(t, next(t, got)); m["message"] != fmt.Sprint("n", i) {
			t.Fatal(i, m)
		}
	}
	if a, b := payload(t, next(t, got)), payload(t, next(t, got)); a["event"] != "siem.unreachable" || b["event"] != "siem.restored" {
		t.Error(a, b)
	}

	// Couper l'envoi prévient d'abord le SIEM.
	if code, out := c.call("DELETE", "/api/siem", nil); code != 200 {
		t.Fatal(out)
	}
	if m := payload(t, next(t, got)); m["event"] != "siem.disabled" || m["user"] != "admin" {
		t.Error(m)
	}
	s.event("info", "après")
	if s.store.View().SIEM != nil || send() != nil || len(got) != 0 {
		t.Error("envoi encore actif")
	}
}

func (s *Server) siemFlushAll(t *testing.T) {
	t.Helper()
	for more := true; more; {
		var err error
		if more, err = s.siemSend(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	s.siemSend(context.Background()) // l'annonce du retour
}

// Un redémarrage reprend où l'envoi s'était arrêté.
func TestSIEMRestart(t *testing.T) {
	s, c := newTest(t)
	port, got, stop := fakeSIEM(t, "127.0.0.1:0", nil, false)
	if code, out := c.call("POST", "/api/siem", siemInput(port)); code != 200 {
		t.Fatal(out)
	}
	next(t, got)
	next(t, got)
	stop()
	s.event("info", "CSR créée pour %s", "a.fr")
	s.siemSend(context.Background())
	s.Close()
	s.audit.Close()
	_, got, _ = fakeSIEM(t, fmt.Sprint("127.0.0.1:", port), nil, false)
	s2, err := New(s.cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan bool)
	go func() { s2.siemRun(ctx); close(done) }()
	if m := payload(t, next(t, got)); m["certificate"] != "a.fr" {
		t.Error(m)
	}
	s2.event("info", "CSR créée pour %s", "b.fr") // part sans attendre
	if m := payload(t, next(t, got)); m["certificate"] != "b.fr" {
		t.Error(m)
	}
	cancel()
	<-done
	s2.Close()
}

func TestSIEMTLS(t *testing.T) {
	s, c := newTest(t)
	ca, caKey, _ := pki.NewCA("Autorité de test")
	key, _ := pki.NewKey("ecdsa")
	leaf, _ := pki.Sign(ca, caKey, key.Public(), []string{"localhost"}, 10)
	port, got, _ := fakeSIEM(t, "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.Raw}, PrivateKey: key}}}, false)
	in := siemInput(port)
	in["host"], in["proto"] = "localhost", "tls"
	if code, out := c.call("POST", "/api/siem", in); code == 200 || !strings.Contains(out["error"].(string), "autorité inconnue") || s.store.View().SIEM != nil || len(got) != 0 {
		t.Error("autorité inconnue acceptée", out)
	}
	in["ca"] = pki.CertPEM(ca)
	if code, out := c.call("POST", "/api/siem", in); code != 200 || out["confirmed"] != true {
		t.Fatal(out)
	}
	next(t, got)
	in["host"] = "127.0.0.1"
	if code, _ := c.call("POST", "/api/siem", in); code == 200 {
		t.Error("nom différent du certificat accepté")
	}
}

// Un récepteur qui confirmait et se tait : l'envoi est refait. Un récepteur qui n'a jamais confirmé : pas de boucle.
func TestSIEMUnconfirmed(t *testing.T) {
	t.Parallel()
	s, c := newTest(t)
	port, got, _ := fakeSIEM(t, "127.0.0.1:0", nil, true)
	s.store.Update(func(d *DB) error {
		d.SIEM = &SIEMSettings{Host: "127.0.0.1", Port: port, Proto: "tcp", Format: "text", Confirms: true}
		return nil
	})
	if _, err := s.siemSend(context.Background()); err != errUnconfirmed || s.store.View().SIEMPos != 0 {
		t.Error(err)
	}
	next(t, got)
	s.store.Update(func(d *DB) error { d.SIEM = nil; return nil })
	s.siem.reset()
	if code, out := c.call("POST", "/api/siem", siemInput(port)); code != 200 || out["confirmed"] != false {
		t.Error(out)
	}
	if v := s.siemView(s.store.View()); v.Error != "" || v.Confirms {
		t.Errorf("%+v", v)
	}
}

func TestSIEMUDP(t *testing.T) {
	_, c := newTest(t)
	l, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	in := siemInput(l.LocalAddr().(*net.UDPAddr).Port)
	in["proto"] = "udp"
	if code, out := c.call("POST", "/api/siem", in); code != 200 {
		t.Fatal(out)
	}
	b := make([]byte, 4096)
	n, _, _ := l.ReadFrom(b)
	if payload(t, string(b[:n]))["event"] != "siem.test" {
		t.Error(string(b[:n]))
	}
	l.Close()
	if code, _ := c.call("POST", "/api/siem", in); code == 200 {
		t.Error("port fermé accepté")
	}
}

func TestSIEMInput(t *testing.T) {
	_, c := newTest(t)
	for k, v := range map[string]any{"host": "https://a", "port": 0, "proto": "json", "format": "", "header": "x", "framing": "x"} {
		in := siemInput(1)
		in[k] = v
		if code, _ := c.call("POST", "/api/siem", in); code != 400 {
			t.Error(k, code)
		}
	}
	if code, _ := (&testClient{t: t, h: c.h}).call("DELETE", "/api/siem", nil); code != http.StatusUnauthorized {
		t.Error(code)
	}
}

func TestSIEMFormats(t *testing.T) {
	e := auditLine{Event: Event{At: time.Date(2026, 1, 2, 3, 4, 5, 6e6, time.UTC), Level: "error", Message: "a=b|c\\d\r\né"}, ID: "1", Code: "deploy.failed",
		Fields: map[string]string{"srcip": "pas une adresse", "user": "l=ea", "server": "srv", "certificate": "www"}}
	x := &SIEMSettings{Format: "cef", Header: "rfc5424"}
	got := regexp.MustCompile(`Certmanager\|[\d.]+\|`).ReplaceAllString(x.format("h ôte", e), "Certmanager|V|")
	if want := `<107>1 2026-01-02T03:04:05.006Z h--te certmanager - deploy.failed - CEF:0|alcyber.fr|Certmanager|V|deploy.failed|deploy.failed|8|rt=1767323045006 externalId=1 suser=l\=ea dhost=srv cs1Label=certificate cs1=www msg=a\=b|c\\d  é`; got != want {
		t.Errorf("\n%s\n%s", got, want)
	}
	x = &SIEMSettings{Format: "text", Header: "rfc3164"}
	if got := x.format("h", e); !strings.HasSuffix(got, ` h certmanager: a=b|c\d  é event=deploy.failed certificate="www" server="srv" srcip="pas une adresse" user="l=ea"`) {
		t.Error(got)
	}
	x = &SIEMSettings{Format: "json", Proto: "udp"}
	e.Message = strings.Repeat("é", 5000)
	if got := x.format("h", e); len(got) > 1400 {
		t.Error("datagramme trop long", len(got))
	}
}

func TestReadAudit(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a")
	os.WriteFile(p, []byte("un\n\ndeux\ntro"), 0o600)
	f, _ := os.Open(p)
	defer f.Close()
	lines, next, more, err := readAudit(f, 0)
	if err != nil || len(lines) != 2 || next != 9 || !more {
		t.Error(lines, next, more, err)
	}
	// Seule reste une ligne en cours d'écriture : rien à envoyer, et surtout pas de boucle.
	if lines, next, more, _ := readAudit(f, 9); len(lines) != 0 || next != 9 || more {
		t.Error(lines, next, more)
	}
	if lines, _, _, _ := readAudit(f, 1000); len(lines) != 2 {
		t.Error("fichier vidé non repris du début")
	}
	os.WriteFile(p, []byte(strings.Repeat("x", siemChunk+10)+"\nfin\n"), 0o600)
	if lines, next, more, _ := readAudit(f, 0); len(lines) != 1 || next != siemChunk || !more {
		t.Error("ligne démesurée bloquante", len(lines), next, more)
	}
}

// Chaque message du journal a un code, et chaque code correspond à un message existant.
func TestEventKinds(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	seen := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		tree, err := parser.ParseFile(token.NewFileSet(), f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(tree, func(n ast.Node) bool {
			c, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := c.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			i, ok := map[string]int{"event": 1, "eventBy": 2, "success": 1}[sel.Sel.Name]
			if !ok || len(c.Args) <= i {
				return true
			}
			lit, ok := c.Args[i].(*ast.BasicLit)
			if !ok {
				return true
			}
			format, _ := strconv.Unquote(lit.Value)
			k, known := eventKinds[format]
			if !known || k.code == "" {
				t.Errorf("%s : message sans code pour le SIEM : %q", f, format)
			}
			if n := len(c.Args) - i - 1; len(k.fields) > n+1 {
				t.Errorf("%s : trop de champs pour %q", f, format)
			}
			seen[format] = true
			return true
		})
	}
	for k := range eventKinds {
		if !seen[k] {
			t.Errorf("code sans message : %q", k)
		}
	}
}
