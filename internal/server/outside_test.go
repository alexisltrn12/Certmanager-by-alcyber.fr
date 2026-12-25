package server

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"certmanager/internal/pki"
	"certmanager/internal/proto"
)

// outsideTest ouvre le port des machines extérieures sur un port libre.
func outsideTest(t *testing.T) (*Server, *testClient, *testClient) {
	t.Helper()
	s, c := newTest(t)
	s.outsideListen = "127.0.0.1:0"
	t.Cleanup(s.closeOutside)
	if code, out := c.call("POST", "/api/outside", map[string]any{"name": "agents.exemple.fr", "port": 9000}); code != 200 || out["url"] != "https://agents.exemple.fr:9000" {
		t.Fatal(code, out)
	}
	return s, c, &testClient{t: t, h: s.outsideRoutes(), cookie: c.cookie}
}

func fakeBinary(t *testing.T) []byte {
	saved := agentBinaries
	t.Cleanup(func() { agentBinaries = saved })
	data := bytes.Repeat([]byte("agent"), 1000)
	agentBinaries = func() map[string]*agentBinary {
		return map[string]*agentBinary{"linux-amd64": {id: "linux-amd64", file: "certagent", data: data, sum: "abc123"}}
	}
	return data
}

func getFrom(h http.Handler, path string, auth string) *httptest.ResponseRecorder {
	w, r := httptest.NewRecorder(), httptest.NewRequest("GET", path, nil)
	if auth != "" {
		r.Header.Set("Authorization", "Bearer "+auth)
	}
	h.ServeHTTP(w, r)
	return w
}

// Même avec une session d'administrateur, rien de l'interface ne répond sur ce port.
func TestOutsideShowsNothing(t *testing.T) {
	s, _, out := outsideTest(t)
	fakeBinary(t)
	paths := []string{"GET /", "GET /index.html", "GET /app.js", "GET /api/login", "POST /api/login", "POST " + mcpPath, "GET " + mcpPath,
		"GET /agent/v1/", "GET /agent/v1/download/linux-amd64", "GET /agent/v1/download/linux-amd64/", "GET /agent/v1/download/linux-amd64/faux", "GET /agent/v1/../../api/state"}
	for _, a := range s.api() {
		paths = append(paths, a.pattern)
	}
	for _, p := range paths {
		method, path, _ := strings.Cut(p, " ")
		if code, body := out.call(method, strings.ReplaceAll(path, "{id}", "x"), map[string]any{}); code != 404 && code != 405 && code != 307 || len(body) > 0 {
			t.Errorf("%s répond %d %v", p, code, body)
		}
	}
	for _, p := range []string{"POST " + syncPath, "GET /agent/v1/check", "GET /agent/v1/deployments/x/bundle", "POST /agent/v1/deployments/x/report", "POST /agent/v1/discovery"} {
		method, path, _ := strings.Cut(p, " ")
		if code, _ := out.call(method, path, map[string]any{}); code != 401 {
			t.Errorf("%s sans accès : %d", p, code)
		}
	}
}

func TestOutsideEnroll(t *testing.T) {
	s, c, out := outsideTest(t)
	data := fakeBinary(t)
	_, cmds := c.call("POST", "/api/tokens", nil)
	cmd := func(where string) string {
		return cmds[where].(map[string]any)["linux-amd64"].(map[string]any)["server"].(string)
	}
	in, ext := cmd("inside"), cmd("outside")
	if !strings.Contains(in, "https://certs.exemple.fr:8443/agent/v1/download/linux-amd64 ") || strings.Contains(in, "agents.exemple.fr") {
		t.Error(in)
	}
	if !strings.Contains(ext, "--server https://agents.exemple.fr:9000 ") || strings.Contains(ext, "certs.exemple.fr") {
		t.Error(ext)
	}
	_, path, _ := strings.Cut(ext, "https://agents.exemple.fr:9000")
	path, _, _ = strings.Cut(path, " ")
	_, tok, _ := strings.Cut(ext, "--token ")
	tok, _, _ = strings.Cut(tok, " ")
	// L'adresse de téléchargement circule avant que le serveur soit vérifié : le code d'enrôlement n'y est pas.
	if strings.Contains(path, tok) || strings.Contains(path, hashToken(tok)) {
		t.Fatal("code d'enrôlement dans l'adresse", path)
	}
	if w := getFrom(out.h, path, ""); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), data) {
		t.Error(w.Code)
	}

	code, got := out.call("POST", "/agent/v1/enroll", proto.EnrollRequest{Token: tok, Name: "vps", OS: "linux", Arch: "amd64", Version: proto.AgentVersion})
	if code != 200 {
		t.Fatal(code, got)
	}
	if w := getFrom(out.h, path, ""); w.Code != 404 {
		t.Error("téléchargement encore ouvert après l'ajout", w.Code)
	}
	id := got["agentId"].(string)
	access := id + "." + got["secret"].(string)
	if w := getFrom(out.h, "/agent/v1/download/linux-amd64", access); w.Code != 200 {
		t.Error("un agent relié ne peut pas se mettre à jour", w.Code)
	}
	if w := getFrom(out.h, "/agent/v1/download/linux-amd64", id+".faux"); w.Code != 404 {
		t.Error(w.Code)
	}
	if a := s.store.View().Agents[id]; !a.Outside {
		t.Error("machine non signalée comme extérieure")
	}

	// Changer l'adresse couperait cette machine : il faut confirmer.
	change := map[string]any{"name": "autre.exemple.fr", "port": 9000}
	if code, r := c.call("POST", "/api/outside", change); code != 200 || r["url"] != nil || len(r["machines"].([]any)) != 1 {
		t.Error(code, r)
	}
	if n := s.store.View().Outside.Name; n != "agents.exemple.fr" {
		t.Error(n)
	}
	// Un passage par l'autre port la remet parmi les machines internes.
	r := httptest.NewRequest("POST", syncPath, strings.NewReader(`{"version":"1.27.0"}`))
	r.Header.Set("Authorization", "Bearer "+access)
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, r)
	if w.Code != 200 || s.store.View().Agents[id].Outside {
		t.Error(w.Code, w.Body)
	}
}

// Une rafale de faux codes est arrêtée, sans gêner l'agent déjà relié derrière la même adresse ni la page de connexion.
func TestOutsideLimits(t *testing.T) {
	s, c, out := outsideTest(t)
	s.store.Update(func(d *DB) error {
		d.Agents["n"] = &Agent{ID: "n", Name: "vps", OS: "linux", SecretHash: hashToken("s")}
		return nil
	})
	events := len(s.store.View().Events)
	last := 0
	for range outsideFailures + 1 {
		last, _ = out.call("POST", "/agent/v1/enroll", map[string]any{"token": "faux", "name": "x", "os": "linux"})
	}
	if last != 429 {
		t.Error("essais non limités", last)
	}
	if n := len(s.store.View().Events); n != events {
		t.Error("un inconnu écrit dans le journal", n-events)
	}
	if w := getFrom(out.h, "/agent/v1/check", "n.s"); w.Code != 200 {
		t.Error("l'agent relié est bloqué par les essais d'un autre", w.Code)
	}
	if code, _ := c.call("POST", "/api/login", map[string]any{"password": testPw}); code != 200 {
		t.Error("connexion à l'interface bloquée", code)
	}
	s.outside.failures = tally{}
	big := map[string]any{"token": strings.Repeat("x", outsideBody), "name": "x", "os": "linux"}
	if code, _ := out.call("POST", "/agent/v1/enroll", big); code != 400 {
		t.Error("demande trop grosse acceptée", code)
	}
	// Déclarer un proxy ne permet pas de changer d'adresse sur ce port.
	s.cfg.proxies = nil
	r := httptest.NewRequest("GET", "/agent/v1/check", nil)
	r.Header.Set("Authorization", "Bearer n.s")
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	out.h.ServeHTTP(httptest.NewRecorder(), r)
	if a := s.store.View().Agents["n"].address(); a != "192.0.2.1" {
		t.Error("adresse inventée retenue", a)
	}
}

func TestTally(t *testing.T) {
	var x tally
	for i := range outsideFailures {
		if !x.take("a") {
			t.Fatal(i)
		}
	}
	if x.take("a") || !x.take("b") {
		t.Error("limite par adresse")
	}
	x.refund("a")
	if !x.take("a") {
		t.Error("essai non rendu")
	}
	x.since = time.Now().Add(-failWindow - time.Second)
	if !x.take("a") {
		t.Error("limite jamais levée")
	}
	for i := range outsideTracked + 5 {
		x.take(string(rune(i + 0x4e00)))
	}
	if len(x.n) > outsideTracked {
		t.Error("mémoire sans limite", len(x.n))
	}
}

func TestOutsidePort(t *testing.T) {
	s, c, _ := outsideTest(t)
	addr := s.outside.addr.String()
	dial := func(alpn ...string) (tls.ConnectionState, error) {
		n, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: alpn})
		if err != nil {
			return tls.ConnectionState{}, err
		}
		defer n.Close()
		return n.ConnectionState(), nil
	}
	st, err := dial("h2", "http/1.1")
	if err != nil {
		t.Fatal(err)
	}
	if st.NegotiatedProtocol == "h2" {
		t.Error("HTTP/2 actif")
	}
	leaf := st.PeerCertificates[0]
	if !slices.Equal(leaf.DNSNames, []string{"agents.exemple.fr"}) || len(leaf.IPAddresses) > 0 {
		t.Error("noms internes montrés à l'extérieur", leaf.DNSNames, leaf.IPAddresses)
	}
	pool := x509.NewCertPool()
	pool.AddCert(s.tls.authority().cert)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: "agents.exemple.fr"}); err != nil {
		t.Error(err)
	}
	cli := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err := cli.Get("https://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 404 || strings.Contains(strings.ToLower(string(body)), "certmanager") {
		t.Error(resp.Status, string(body))
	}

	// Le nom change sans rouvrir le port.
	if code, _ := c.call("POST", "/api/outside", map[string]any{"name": "203.0.113.7", "port": 443}); code != 200 {
		t.Fatal(code)
	}
	if st, err := dial(); err != nil || len(st.PeerCertificates[0].IPAddresses) != 1 {
		t.Error(err)
	}
	_, state := c.call("GET", "/api/state", nil)
	if v := state["outside"].(map[string]any); v["open"] != true || v["url"] != "https://203.0.113.7:443" {
		t.Error(v)
	}

	if code, _ := c.call("DELETE", "/api/outside", nil); code != 200 {
		t.Fatal(code)
	}
	if _, err := dial(); err == nil {
		t.Error("port encore ouvert")
	}
	if _, cmds := c.call("POST", "/api/tokens", nil); cmds["outside"] != nil {
		t.Error("commande extérieure sans port ouvert")
	}
}

func TestOutsideRefusals(t *testing.T) {
	s, c := newTest(t)
	for _, in := range []map[string]any{{"name": "*.exemple.fr", "port": 8444}, {"name": "a.exemple.fr", "port": 0}, {"name": "", "port": 8444}} {
		if code, _ := c.call("POST", "/api/outside", in); code != 400 {
			t.Errorf("%v : %d", in, code)
		}
	}
	if code, out := c.call("POST", "/api/outside", map[string]any{"name": "inconnu.exemple.fr", "port": 8444}); code != 200 || out["unknown"] == nil {
		t.Error(code, out)
	}
	// Port déjà pris : rien n'est enregistré.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	s.outsideListen = ln.Addr().String()
	if code, _ := c.call("POST", "/api/outside", map[string]any{"name": "a.exemple.fr", "port": 8444}); code != 400 {
		t.Error(code)
	}
	if s.store.View().Outside != nil || s.outsideOpen() {
		t.Error("réglage gardé malgré l'échec")
	}
}

func TestCappedListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	l := newCappedListener(ln, 10, 2)
	got := make(chan net.Conn, 10)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			got <- c
		}
	}()
	open := func() net.Conn {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	open()
	open()
	first := <-got
	<-got
	third := open()
	third.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := third.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Error("connexion en trop acceptée", err)
	}
	first.Close()
	first.Close() // ne compte qu'une fois
	open()
	select {
	case <-got:
	case <-time.After(5 * time.Second):
		t.Error("place non rendue")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total != 2 {
		t.Error(l.total)
	}
}

// Le serveur a un certificat par port et les refait à chaque démarrage : aucun ne doit passer pour un certificat oublié.
func TestOwnCertsAreManaged(t *testing.T) {
	s, c, _ := outsideTest(t)
	s.cfg.Alerts.WebhookURL, s.cfg.Alerts.Days = "http://127.0.0.1:1", []int{30}
	s.store.Update(func(d *DB) error {
		d.Agents["a"] = &Agent{ID: "a", Name: "SRV", Version: "1.27.0", SecretHash: hashToken("s"), LastSeen: time.Now()}
		return nil
	})
	inside, err1 := s.tls.get(nil)
	outside, err2 := s.tls.outsideCert("agents.exemple.fr")
	// Même nom d'autorité, mais pas la même clé : le nom ne prouve rien.
	fake, fakeKey, err3 := pki.NewCA(serverCAName)
	key, err4 := pki.NewKey("ecdsa")
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		t.Fatal(err)
	}
	other, err := pki.Sign(fake, fakeKey, key.Public(), []string{"imitation.exemple.fr"}, 90)
	if err != nil {
		t.Fatal(err)
	}
	in := proto.Discovery{Request: 1}
	for _, der := range [][]byte{inside.Certificate[0], outside.Certificate[0], other.Raw} {
		in.Certs = append(in.Certs, proto.FoundCert{DER: der, Places: []proto.Place{{Kind: "port", Where: "port 8444"}}})
	}
	body, _ := json.Marshal(in)
	r, w := httptest.NewRequest("POST", "/agent/v1/discovery", bytes.NewReader(body)), httptest.NewRecorder()
	r.Header.Set("Authorization", "Bearer a.s")
	if c.h.ServeHTTP(w, r); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	check := func(when string) {
		t.Helper()
		certs := s.discoveryView(s.store.View())["agents"].([]sourceView)[0].Certs
		if len(certs) != 3 || !certs[0].Own || !certs[1].Own || certs[2].Own {
			t.Errorf("%s : %+v", when, certs)
		}
		if found := s.foundOn(s.store.View(), time.Now()); len(found) != 1 || found[pki.SHA256(other)] == nil {
			t.Errorf("%s, alertes : %v", when, found)
		}
	}
	check("après l'analyse")
	s.disco = openDiscovery(s.store.conn)
	s.tls.use(nil, ServerCAState{}) // les deux certificats seront refaits, comme au démarrage
	check("après un redémarrage")
}
