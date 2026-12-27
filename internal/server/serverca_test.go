package server

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"certmanager/internal/pki"
	"certmanager/internal/proto"

	"filippo.io/age"
)

// addAgent relie un agent dont l'accès est ID.s et qui annonce les autorités cas.
func addAgent(s *Server, id, version string, cas ...string) {
	s.store.Update(func(d *DB) error {
		d.Agents[id] = &Agent{ID: id, Name: id, OS: "linux", Version: version, SecretHash: hashToken("s"), LastSeen: time.Now(), CAs: cas,
			Addresses: []AgentAddress{{IP: "192.0.2.1"}}}
		return nil
	})
}

func syncAs(t *testing.T, c *testClient, cas ...string) (out proto.SyncResponse) {
	t.Helper()
	code, body := agentFrom(c, "192.0.2.1", "POST", "/agent/v1/sync", proto.SyncRequest{Version: proto.AgentVersion, CAs: cas})
	if code != 200 {
		t.Fatal(body)
	}
	json.Unmarshal([]byte(body), &out)
	return out
}

// accepts dit si un client qui ne connaît que root accepte le certificat présenté.
func accepts(t *testing.T, s *Server, root string) bool {
	t.Helper()
	c, err := s.tls.get(nil)
	if err != nil {
		t.Fatal(err)
	}
	o := x509.VerifyOptions{Roots: x509.NewCertPool(), Intermediates: x509.NewCertPool(), DNSName: "certs.exemple.fr"}
	o.Roots.AppendCertsFromPEM([]byte(root))
	for _, der := range c.Certificate[1:] {
		x, _ := x509.ParseCertificate(der)
		o.Intermediates.AddCert(x)
	}
	_, err = c.Leaf.Verify(o)
	return err == nil
}

// agingCA remplace l'autorité par une autre, créée il y a neuf ans et valable encore 370 jours.
func agingCA(t *testing.T, s *Server) {
	t.Helper()
	key, _ := pki.NewKey("ecdsa")
	x := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: serverCAName}, NotBefore: time.Now().AddDate(-9, 0, 0),
		NotAfter: time.Now().AddDate(0, 0, 370), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, x, x, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	crt, path := s.cfg.serverCAFiles()
	os.WriteFile(crt, []byte(pki.CertPEM(ca)), 0o644)
	if err := s.store.writeCAKey(path, key); err != nil {
		t.Fatal(err)
	}
	s.tls.use(&localCA{ca, key, serverCADays}, ServerCAState{})
}

func TestServerCARotation(t *testing.T) {
	s, c := newTest(t)
	agingCA(t, s)
	old := s.tls.caFingerprint()
	oldPEM := pki.CertPEM(s.tls.authority().cert)
	end := s.tls.authority().cert.NotAfter
	addAgent(s, "n", proto.AgentVersion, old)
	addAgent(s, "ancien", "1.20.0")
	addAgent(s, "proxy", proto.AgentVersion, strings.Repeat("a", 64)) // ne voit que le certificat de son proxy
	st := func() ServerCAState { return s.store.View().serverCA() }

	s.tickServerCA(time.Now())
	if st().Next != nil || syncAs(t, c, old).Trust != nil {
		t.Fatal("remplacement commencé trop tôt")
	}
	s.tickServerCA(time.Now().AddDate(0, 0, 6))
	n := st().Next
	if n == nil || strings.Contains(n.KeyEnc, "PRIVATE") {
		t.Fatal("nouvelle autorité absente ou clé en clair")
	}
	fresh := pemSHA256(n.PEM)
	if tr := syncAs(t, c, old).Trust; tr == nil || pemSHA256(tr.Add) != fresh || len(tr.Drop) > 0 {
		t.Fatalf("%+v", tr)
	}
	if syncAs(t, c, old, fresh).Trust != nil {
		t.Error("envoi répété")
	}
	if syncAs(t, c, strings.Repeat("b", 64)).Trust != nil {
		t.Error("autorité envoyée à un agent qui n'en a pas besoin")
	}
	syncAs(t, c, old, fresh)
	s.tickServerCA(time.Now())
	if s.tls.caFingerprint() != old {
		t.Fatal("bascule sans attendre l'agent trop ancien")
	}
	if late := s.lateAgents(s.store.View()); len(late) != 1 || late[0].Why != "version" {
		t.Errorf("%+v", late)
	}

	// Passé le délai, la bascule a lieu et l'agent trop ancien reste relié.
	s.tickServerCA(time.Now().Add(caWait + time.Hour))
	if s.tls.caFingerprint() != fresh || !accepts(t, s, oldPEM) || !accepts(t, s, n.PEM) {
		t.Fatal("la nouvelle autorité n'est pas reconnue par tous")
	}
	if b, _ := os.ReadFile(filepath.Join(s.cfg.DataDir, "server-ca.key")); !strings.Contains(string(b), caKeyBlock) {
		t.Error("clé écrite en clair")
	}
	if tr := syncAs(t, c, old, fresh).Trust; tr != nil {
		t.Error("ancienne autorité retirée trop tôt")
	}
	s.tickServerCA(time.Now().Add(caKeep + time.Hour))
	if st().Previous == "" {
		t.Error("ancienne autorité retirée alors qu'un agent en dépend")
	}
	// Alerte unique avant la fin de l'ancienne.
	for len(s.notifyCh) > 0 {
		<-s.notifyCh
	}
	for range 2 {
		s.tickServerCA(end.Add(-caLastCall + time.Hour))
	}
	if len(s.notifyCh) != 1 || !strings.Contains((<-s.notifyCh).msg, "ancien") {
		t.Error("alerte absente ou répétée")
	}
	// Redémarrage : tout est retrouvé.
	s.Close()
	s, err := New(s.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if s.tls.caFingerprint() != fresh || !accepts(t, s, oldPEM) {
		t.Error("remplacement perdu au redémarrage")
	}
	c.h = s.routes()
	s.store.Update(func(d *DB) error { delete(d.Agents, "ancien"); return nil })
	s.tickServerCA(time.Now().Add(caKeep + time.Hour))
	if st := s.store.View().serverCA(); st.Previous != "" || accepts(t, s, oldPEM) || !accepts(t, s, n.PEM) {
		t.Error("ancienne autorité gardée")
	}
	if tr := syncAs(t, c, old, fresh).Trust; tr == nil || tr.Add != "" || len(tr.Drop) != 1 || tr.Drop[0] != old {
		t.Errorf("%+v", tr)
	}
	s.Close()
}

// Un arrêt au milieu de la bascule, ou une sauvegarde faite à ce moment, ne laisse jamais un serveur sans autorité valable.
func TestServerCAInterrupted(t *testing.T) {
	for _, stolen := range []bool{false, true} {
		for step := range 4 {
			s, _ := newTest(t)
			addAgent(s, "n", proto.AgentVersion)
			oldPEM := pki.CertPEM(s.tls.authority().cert)
			if err := s.prepareCA(stolen, 10); err != nil {
				t.Fatal(err)
			}
			n := s.store.View().serverCA().Next
			crt, key := s.cfg.serverCAFiles()
			if step != 3 { // 3 : base d'avant la bascule, fichiers d'après
				s.store.Update(func(d *DB) error { d.ServerCA.Switching = true; return nil })
			}
			before, _ := os.ReadFile(crt)
			if step > 0 {
				if _, err := s.installNext(n); err != nil {
					t.Fatal(err)
				}
			}
			if step == 1 { // arrêt entre les deux fichiers
				os.WriteFile(crt, before, 0o644)
			}
			s.Close()
			s, err := New(s.cfg)
			if err != nil {
				t.Fatal(stolen, step, err)
			}
			if s.tls.caFingerprint() != pemSHA256(n.PEM) || s.store.View().serverCA().Next != nil {
				t.Error(stolen, step, "remplacement non terminé")
			}
			if accepts(t, s, oldPEM) == stolen || s.store.View().Agents["n"].Suspended != stolen {
				t.Error(stolen, step, "ancienne autorité mal traitée")
			}
			if _, err := os.Stat(key); err != nil {
				t.Error(err)
			}
			s.Close()
		}
	}
}

func TestServerCAWriteFailure(t *testing.T) {
	s, c := newTest(t)
	defer s.Close()
	addAgent(s, "n", proto.AgentVersion, s.tls.caFingerprint())
	fp := s.tls.caFingerprint()
	crt, _ := s.cfg.serverCAFiles()
	b, _ := os.ReadFile(crt)
	os.Remove(crt)
	os.MkdirAll(filepath.Join(crt, "x"), 0o700) // illisible, et impossible à remplacer
	if code, _ := c.call("POST", "/api/server-ca/replace", map[string]any{"stolen": true, "confirm": testPw}); code == 200 {
		t.Fatal("échec non signalé")
	}
	st := s.store.View().serverCA()
	if s.tls.caFingerprint() != fp || st.Next != nil || st.Switching || s.store.View().Agents["n"].Suspended {
		t.Errorf("état incohérent après un échec : %+v", st)
	}
	os.RemoveAll(crt)
	os.WriteFile(crt, b, 0o644)
}

func TestServerCAStolen(t *testing.T) {
	s, c := newTest(t)
	defer s.Close()
	old, oldPEM := s.tls.caFingerprint(), pki.CertPEM(s.tls.authority().cert)
	addAgent(s, "n", proto.AgentVersion, old)
	c.call("POST", "/api/tokens", nil)
	if code, _ := c.call("POST", "/api/server-ca/replace", map[string]any{"stolen": true, "confirm": "faux"}); code != 403 {
		t.Error("mot de passe non exigé")
	}
	// Un remplacement normal commencé avant le vol est abandonné : sa clé a pu être lue aussi.
	if code, out := c.call("POST", "/api/server-ca/replace", map[string]any{"confirm": testPw}); code != 200 {
		t.Fatal(out)
	}
	if code, _ := c.call("POST", "/api/server-ca/replace", map[string]any{"confirm": testPw}); code != 400 {
		t.Error("deux remplacements à la fois")
	}
	pending := pemSHA256(s.store.View().serverCA().Next.PEM)
	if code, out := c.call("POST", "/api/server-ca/replace", map[string]any{"stolen": true, "confirm": testPw}); code != 200 {
		t.Fatal(out)
	}
	db := s.store.View()
	fresh := s.tls.caFingerprint()
	if fresh == old || fresh == pending || accepts(t, s, oldPEM) || len(db.Tokens) > 0 || db.serverCA().Cross != "" {
		t.Fatal("l'autorité volée sert encore")
	}
	for _, x := range [][2]string{{"POST", "/agent/v1/sync"}, {"GET", "/agent/v1/check"}, {"GET", "/agent/v1/deployments/x/bundle"}} {
		if code, _ := agentFrom(c, "192.0.2.1", x[0], x[1], proto.SyncRequest{}); code != 403 {
			t.Error("accès encore ouvert", x, code)
		}
	}
	relink := func(tok string) (int, string) {
		return agentFrom(c, "192.0.2.1", "POST", "/agent/v1/relink", proto.RelinkRequest{Token: tok, Version: proto.AgentVersion})
	}
	if code, _ := relink("x"); code != 403 {
		t.Error("code inventé accepté", code)
	}
	code, out := c.call("POST", "/api/server-ca/relink", nil)
	if code != 200 {
		t.Fatal(out)
	}
	cmd := out["inside"].(map[string]any)["linux-amd64"].(map[string]any)["file"].(string)
	if !strings.Contains(cmd, "relink --token ") || !strings.Contains(cmd, "--ca-sha256 "+fresh) {
		t.Fatal(cmd)
	}
	tok := strings.Fields(cmd[strings.Index(cmd, "--token "):])[1]
	if code, _ := agentFrom(c, "192.0.2.1", "POST", "/agent/v1/enroll", proto.EnrollRequest{Token: tok, Name: "x", OS: "linux"}); code != 403 {
		t.Error("ce code ne doit pas ajouter de machine")
	}
	var secret string
	for range 2 { // la seconde fois : l'agent n'a pas pu enregistrer la première réponse
		code, body := relink(tok)
		var r proto.EnrollResponse
		json.Unmarshal([]byte(body), &r)
		if code != 200 || r.Secret == secret {
			t.Fatal(code, body)
		}
		secret = r.Secret
	}
	if code, _ := agentFrom(c, "192.0.2.1", "GET", "/agent/v1/check", nil); code != 401 {
		t.Error("l'ancien accès fonctionne encore", code)
	}
	a := s.store.View().Agents["n"]
	if a.Suspended || a.SecretHash != hashToken(secret) || a.Name != "n" {
		t.Errorf("%+v", a)
	}
	s.store.Update(func(d *DB) error {
		d.Agents["n"].SecretHash, d.Agents["n"].RelinkHash = hashToken("s"), hashToken("vieux")
		return nil
	})
	if tr := syncAs(t, c, fresh, old).Trust; tr == nil || len(tr.Drop) != 1 || tr.Drop[0] != old {
		t.Errorf("%+v", tr)
	}
	if s.store.View().Agents["n"].RelinkHash != "" {
		t.Error("ancien accès gardé")
	}
}

// Une sauvegarde faite pendant un remplacement se restaure, et le remplacement continue.
func TestServerCABackup(t *testing.T) {
	s, _ := newTest(t)
	addAgent(s, "n", "1.20.0")
	s.cfg.path = filepath.Join(t.TempDir(), "server.json")
	os.WriteFile(s.cfg.path, []byte("{}"), 0o600)
	if err := s.prepareCA(false, 10); err != nil {
		t.Fatal(err)
	}
	next := pemSHA256(s.store.View().serverCA().Next.PEM)
	id, _ := age.GenerateX25519Identity()
	var b bytes.Buffer
	if err := s.writeBackup(t.Context(), &b, t.TempDir(), signKey(id), id.Recipient()); err != nil {
		t.Fatal(err)
	}
	s.Close()
	dir := filepath.Join(t.TempDir(), "data")
	if err := restoreData(io.Discard, &b, id.String(), dir); err != nil {
		t.Fatal(err)
	}
	s2, err := New(&Config{DataDir: dir, Listen: ":8443", Hostnames: []string{"certs.exemple.fr"}})
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	s2.tickServerCA(time.Now().Add(caWait + time.Hour))
	if s2.tls.caFingerprint() != next {
		t.Error("remplacement perdu à la restauration")
	}
}

// Avec un certificat fourni par l'utilisateur, il n'y a rien à remplacer.
func TestServerCAOwnCertificate(t *testing.T) {
	s, c := newTest(t)
	defer s.Close()
	s.tls.ca, s.tls.cert, s.tls.loaded = nil, &tls.Certificate{}, time.Now()
	s.tickServerCA(time.Now().AddDate(20, 0, 0))
	if s.store.View().ServerCA != nil || s.serverCAView(s.store.View()) != nil {
		t.Error("autorité créée sans raison")
	}
	if code, _ := c.call("POST", "/api/server-ca/replace", map[string]any{"confirm": testPw}); code != 400 {
		t.Error(code)
	}
}

func lasts(t *testing.T, ca *x509.Certificate, years int) {
	t.Helper()
	if d := time.Until(ca.NotAfter.AddDate(-years, 0, 0)).Abs(); d > 48*time.Hour || caYears(ca) != years {
		t.Errorf("fin le %s, attendue dans %d ans", ca.NotAfter, years)
	}
}

func TestServerCAYearsAtFirstLogin(t *testing.T) {
	cfg := &Config{Listen: ":8443", Hostnames: []string{"certs.exemple.fr"}, DataDir: t.TempDir()}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c := &testClient{t: t, h: s.routes()}
	c.call("POST", "/api/login", map[string]any{"login": "admin", "password": firstPW(t, cfg.DataDir)})
	if _, out := c.call("GET", "/api/state", nil); out["chooseCa"] != true {
		t.Fatal(out)
	}
	first, shown := s.tls.authority().cert, s.tls.cert.Leaf
	lasts(t, first, 10)
	if code, _ := c.call("POST", "/api/password", map[string]any{"next": testPw, "caYears": 500}); code != 400 || !s.store.View().MustChange {
		t.Error("durée inconnue acceptée", code)
	}
	if code, out := c.call("POST", "/api/password", map[string]any{"next": testPw, "caYears": 50}); code != 200 {
		t.Fatal(out)
	}
	s.passEnroll() // la double authentification activée, la session a tous ses droits
	ca := s.tls.authority().cert
	lasts(t, ca, 50)
	if due := caDue(ca); !due.Equal(ca.NotAfter.Add(-365 * 24 * time.Hour)) {
		t.Errorf("remplacement prévu le %s", due)
	}
	// Le navigateur a accepté ce certificat : il ne change pas, mais les agents y trouvent la nouvelle autorité.
	now, _ := s.tls.get(nil)
	if !now.Leaf.Equal(shown) || len(now.Certificate) != 2 || !bytes.Equal(now.Certificate[1], ca.Raw) || !accepts(t, s, pki.CertPEM(ca)) {
		t.Error("certificat présenté changé, ou sans la nouvelle autorité")
	}
	if code, _ := c.call("POST", "/api/password", map[string]any{"current": testPw, "next": testPw, "caYears": 20}); code != 200 || !s.tls.authority().cert.Equal(ca) {
		t.Error("durée changée après la première connexion", code)
	}
	addAgent(s, "a", proto.AgentVersion)
	if s.chooseCAYears(20) == nil {
		t.Error("autorité changée alors qu'une machine la connaît")
	}
	s.Close()
	if s, err = New(cfg); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if !s.tls.authority().cert.Equal(ca) || !accepts(t, s, pki.CertPEM(ca)) {
		t.Error("autorité perdue au redémarrage")
	}
}

func TestServerCAYearsAtReplacement(t *testing.T) {
	s, c := newTest(t)
	defer s.Close()
	agingCA(t, s)
	old := pki.CertPEM(s.tls.authority().cert)
	addAgent(s, "ancien", "1.20.0")
	if code, _ := c.call("POST", "/api/server-ca/replace", map[string]any{"years": 11, "confirm": testPw}); code != 400 {
		t.Error("durée inconnue acceptée", code)
	}
	if code, out := c.call("POST", "/api/server-ca/replace", map[string]any{"years": 50, "confirm": testPw}); code != 200 {
		t.Fatal(out)
	}
	s.tickServerCA(time.Now().Add(caWait + time.Hour))
	ca := s.tls.authority().cert
	lasts(t, ca, 50)
	if !accepts(t, s, old) || !accepts(t, s, pki.CertPEM(ca)) {
		t.Error("un agent ne reconnaît plus le serveur")
	}
	if v := s.serverCAView(s.store.View()); v.Years != 50 {
		t.Error(v.Years)
	}
	// La suivante, créée toute seule, dure autant.
	s.store.Update(func(d *DB) error { d.ServerCA = nil; return nil })
	s.tickServerCA(caDue(ca).Add(time.Hour))
	n := s.store.View().serverCA().Next
	if n == nil {
		t.Fatal("remplacement automatique absent")
	}
	lasts(t, onePEM(n.PEM), 50)
}
