package server

import (
	"crypto/tls"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"testing"
	"time"

	"certmanager/internal/pki"
	"certmanager/internal/proto"
)

func TestReached(t *testing.T) {
	const day = 24 * time.Hour
	days := []int{30, 14, 7, 3, 1}
	for _, c := range []struct{ left, life, want int }{
		{40, 365, 0}, {30, 365, 30}, {10, 365, 14}, {0, 365, -1},
		{28, 90, 0}, {22, 90, 30}, {14, 90, 14}, // Certbot renouvelle à 30 jours : pas d'alerte à ce moment-là
		{2, 6, 0}, {1, 6, 1},
	} {
		if got := reached(time.Duration(c.left)*day, time.Duration(c.life)*day/4, days); got != c.want {
			t.Errorf("%+v : %d", c, got)
		}
	}
}

func TestFoundAlerts(t *testing.T) {
	s, _ := newTest(t)
	s.cfg.Alerts.Days = []int{30, 7}
	now := time.Now()
	f := func(name string, days int, kind, where string) foundCert {
		return foundCert{Fingerprint: "f-" + name, Name: name, Domains: []string{name}, IssuerCN: "AC", NotBefore: now.AddDate(-1, 0, 0),
			NotAfter: now.Add(time.Duration(days)*24*time.Hour + time.Hour), Places: []proto.Place{{Kind: kind, Where: where}}}
	}
	managed, old, live := f("gere.fr", 3, "port", "port 443"), f("remplace.fr", 3, "file", "/a.pem"), f("remplace.fr", 300, "file", "/b.pem")
	live.Fingerprint = "f-nouveau"
	rdp := f("poste", 3, "store", "Remote Desktop")
	rdp.SelfSigned = true
	certs := []foundCert{managed, old, live, rdp, f("site.fr", 20, "port", "port 443"), f("loin.fr", 200, "port", "port 443"),
		f("oublie.fr", -50, "file", "/c.pem"), f("mort.fr", -2, "port", "port 8443")}
	s.store.Update(func(d *DB) error {
		d.Certificates["g"] = &Certificate{ID: "g", Name: "gere.fr", Source: "import", Versions: []Version{{Fingerprint: "f-gere.fr", NotAfter: now.AddDate(1, 0, 0)}}}
		d.Agents["a"] = &Agent{ID: "a", Name: "SRV-WEB", LastSeen: now}
		return nil
	})
	report := func(at time.Time, l ...foundCert) {
		s.disco.update(func(d *discoveryData) {
			d.Agents["a"] = &discoveryReport{At: at, Certs: l}
			d.Network = &discoveryReport{At: at, Certs: []foundCert{f("site.fr", 20, "port", "192.0.2.1:443")}}
		})
	}
	check := func(at time.Time) string {
		t.Helper()
		s.checkFound(s.store.View(), at)
		select {
		case a := <-s.notifyCh:
			if a.topic != aboutFound || len(s.notifyCh) > 0 {
				t.Fatalf("un seul message attendu : %+v", a)
			}
			return a.msg
		default:
			return ""
		}
	}
	report(now, certs...)
	if check(now) != "" || len(s.disco.data.Alerted) > 0 {
		t.Error("rien ne doit être noté tant qu'aucune alerte n'est réglée")
	}
	s.cfg.Alerts.WebhookURL = "http://127.0.0.1:1"
	msg := check(now)
	for _, want := range []string{"site.fr : expire le", "(20 jours restants)", "SRV-WEB : port 443", "Analyse du réseau : 192.0.2.1:443", "mort.fr : a expiré le"} {
		if !strings.Contains(msg, want) {
			t.Errorf("%q absent de : %s", want, msg)
		}
	}
	for _, no := range []string{"gere.fr", "remplace.fr", "poste", "loin.fr", "oublie.fr"} {
		if strings.Contains(msg, no) {
			t.Errorf("%s ne doit pas être signalé", no)
		}
	}
	if strings.Count(msg, "site.fr :") != 1 {
		t.Error("certificat signalé deux fois")
	}
	s.disco = openDiscovery(s.store.conn)
	if check(now) != "" {
		t.Error("alerte répétée après un redémarrage")
	}
	if check(now.AddDate(0, 0, 14)) != "" {
		t.Error("alerte tirée d'une analyse trop ancienne")
	}
	later := now.AddDate(0, 0, 14)
	report(later, certs...)
	if m := check(later); !strings.Contains(m, "site.fr") || strings.Contains(m, "mort.fr") {
		t.Errorf("deuxième rappel : %s", m)
	}
	gone := now.AddDate(0, 3, 0)
	s.disco.update(func(d *discoveryData) { d.Agents, d.Network = map[string]*discoveryReport{}, nil })
	if check(gone); len(s.disco.data.Alerted) != 0 {
		t.Error("suivi gardé pour des certificats disparus")
	}
	s.disco.update(func(d *discoveryData) { d.Alerted = nil })
	s.store.Update(func(d *DB) error { d.Mail = &MailSettings{Off: true, FoundOff: true}; return nil })
	report(now, certs...)
	if check(now) != "" {
		t.Error("alerte envoyée alors qu'elle est désactivée")
	}
}

func TestMailTexts(t *testing.T) {
	ca, caKey, _ := pki.NewCA("Autorité de test")
	key, _ := pki.NewKey("ecdsa")
	leaf, _ := pki.Sign(ca, caKey, key.Public(), []string{"localhost"}, 10)
	s, c := newTest(t)
	port, got := fakeSMTP(t, tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key}, false)
	if _, out := c.call("GET", "/api/state", nil); out["mailTexts"] != nil {
		t.Error("personnalisation proposée sans e-mail réglé")
	}
	conf := map[string]any{"host": "localhost", "port": port, "security": "starttls", "user": "robot", "password": "secret-smtp",
		"from": "Ancien <certs@exemple.fr>", "to": "a@exemple.fr", "ca": pki.CertPEM(ca)}
	if code, out := c.call("POST", "/api/mail", conf); code != 200 {
		t.Fatal(out)
	}
	read := func() (from, subject, body string) {
		m, err := mail.ReadMessage(strings.NewReader(<-got))
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(m.Body)
		// Le protocole double le point en début de ligne ; le vrai destinataire l'enlève.
		b, _ := io.ReadAll(quotedprintable.NewReader(strings.NewReader(strings.ReplaceAll(string(raw), "\n..", "\n."))))
		a, err := mail.ParseAddress(m.Header.Get("From"))
		if err != nil || a.Address != "certs@exemple.fr" {
			t.Fatal(m.Header, err)
		}
		subject, _ = new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject"))
		return a.Name, subject, strings.ReplaceAll(string(b), "\r\n", "\n")
	}
	if from, subject, body := read(); from != "Ancien" || subject != "Certmanager : e-mail de test" || !strings.Contains(body, "\n\nhttps://certs.exemple.fr:8443\n") {
		t.Errorf("%q %q %q", from, subject, body)
	}
	in := func(subject, body string) map[string]any {
		return map[string]any{"texts": map[string]any{aboutRenew: map[string]any{"subject": subject, "body": body}, aboutRenewed: mailTemplates[aboutRenewed].text()}}
	}
	for _, x := range []map[string]any{in("a\nb", ""), in("", "sans repère"), in("", "{message} {serveur}"), in("{jours}", "")} {
		if code, _ := c.call("POST", "/api/mail/texts", x); code != 400 || len(s.store.View().MailTexts.Texts) > 0 {
			t.Errorf("texte accepté : %v", x)
		}
	}
	for _, x := range []string{"a\r\nBcc: x@y.fr", strings.Repeat("a", 101)} {
		conf["fromName"] = x
		if code, _ := c.call("POST", "/api/mail", conf); code != 400 {
			t.Errorf("nom accepté : %q", x)
		}
	}
	conf["from"], conf["fromName"] = "certs@exemple.fr", "Certmanager ALCYBER.FR"
	if code, out := c.call("POST", "/api/mail", conf); code != 200 {
		t.Fatal(out)
	}
	if from, _, _ := read(); from != "Certmanager ALCYBER.FR" {
		t.Errorf("e-mail de test au nom de %q", from)
	}
	mine := in("[Été] {message}", "Bonjour,\r\n{message}\n.\nVoir {lien}")
	mine["sample"] = aboutRenew
	if code, out := c.call("POST", "/api/mail/texts", mine); code != 200 || len(s.store.View().MailTexts.Texts) > 0 {
		t.Fatal("l'exemple ne doit rien enregistrer", out)
	}
	if from, _, body := read(); from != "Certmanager ALCYBER.FR" || !strings.Contains(body, "Exemple : ") {
		t.Errorf("%q %q", from, body)
	}
	delete(mine, "sample")
	if code, out := c.call("POST", "/api/mail/texts", mine); code != 200 {
		t.Fatal(out)
	}
	if n := len(s.store.View().MailTexts.Texts); n != 1 {
		t.Errorf("%d textes gardés : ceux d'origine ne doivent pas être copiés", n)
	}
	// Un repère venu d'un message n'est pas remplacé, et un retour à la ligne n'ajoute pas d'en-tête.
	if err := s.notify(alert{topic: aboutRenew, msg: "Échec\r\nBcc: x@y.fr {lien}"}); err != nil {
		t.Fatal(err)
	}
	if from, subject, body := read(); from != "Certmanager ALCYBER.FR" || subject != "[Été] Échec Bcc: x@y.fr {lien}" ||
		body != "Bonjour,\nÉchec\nBcc: x@y.fr {lien}\n.\nVoir https://certs.exemple.fr:8443\n" {
		t.Errorf("%q %q %q", from, subject, body)
	}
	if err := s.notify(alert{topic: aboutRenewed, msg: "ok"}); err != nil {
		t.Fatal(err)
	}
	if from, subject, _ := read(); from != "Certmanager ALCYBER.FR" || subject != "Certificat renouvelé" {
		t.Errorf("%q %q", from, subject)
	}
	// Le nom réglé en 1.13.0 s'affiche dans la fenêtre SMTP ; changer de nom garde les textes, et l'effacer le retire.
	_, out := c.call("GET", "/api/state", nil)
	if m := out["mail"].(map[string]any); m["fromName"] != "Certmanager ALCYBER.FR" || m["from"] != "certs@exemple.fr" {
		t.Errorf("%v", m)
	}
	conf["fromName"] = ""
	if code, out := c.call("POST", "/api/mail", conf); code != 200 {
		t.Fatal(out)
	}
	if from, _, _ := read(); from != "" || len(s.store.View().MailTexts.Texts) != 1 {
		t.Errorf("nom gardé (%q) ou textes perdus", from)
	}
}

func TestMailTemplates(t *testing.T) {
	now := time.Date(2030, 1, 2, 3, 4, 0, 0, time.UTC)
	texts := &MailTexts{Texts: map[string]MailText{
		"alert":      {"Mon alerte", "Vu : {message}"},
		"success":    {"Bonne nouvelle", ""},
		aboutExpiry:  {"{certificat} : plus que {jours} jours", "{certificat} expire le {expiration}."},
		aboutInstall: {"", "{certificat} sur {serveur} : {raison}"},
	}}
	for _, x := range []struct {
		format  string
		a       []any
		subject string
		body    string
	}{
		// Textes communs d'avant la 1.32 : gardés par les sujets qui n'ont pas encore le leur.
		{"Le serveur %s ne répond plus depuis plus d'une heure", []any{"SRV"}, "Mon alerte", "Vu : Le serveur SRV ne répond plus depuis plus d'une heure"},
		{"%s installé sur %s", []any{"a.fr", "SRV"}, "Bonne nouvelle", "a.fr installé sur SRV\n\nL"},
		{"Le certificat %s expire le %s (%d jours restants)", []any{"a.fr", "09/01/2030", 7}, "a.fr : plus que 7 jours", "a.fr expire le 09/01/2030."},
		// Une valeur manque : le texte d'origine, et lui seul, remplace la partie concernée.
		{"Le certificat %s a expiré le %s", []any{"a.fr", "01/01/2030"}, "Certificat bientôt expiré", "a.fr expire le 01/01/2030."},
		{"Le site %s de %s n'a pas pu revenir à son ancien certificat : %s", []any{"web", "SRV", "x"}, "Mon alerte", "Le site web de SRV n'a pas pu revenir à son ancien certificat : x\n\nL"},
		// Une valeur qui contient un repère reste telle quelle.
		{"Échec de l'installation de %s sur %s : %s", []any{"a.fr", "SRV", "{lien}"}, "Mon alerte", "a.fr sur SRV : {lien}"},
	} {
		if subject, body := texts.render(eventAlert(x.format, x.a), "L", now); subject != x.subject || body != x.body {
			t.Errorf("%s : %q %q", x.format, subject, body)
		}
	}
	// Enregistrer un seul modèle ne touche pas aux autres, et le texte d'origine peut remplacer un ancien texte commun.
	got, err := readMailTexts(texts, map[string]MailText{aboutRenew: mailTemplates[aboutRenew].text()})
	if err != nil {
		t.Fatal(err)
	}
	for topic := range mailTemplates {
		want := texts.of(topic)
		if topic == aboutRenew {
			want = mailTemplates[aboutRenew].text()
		}
		if got.of(topic) != want {
			t.Errorf("%s : %q au lieu de %q", topic, got.of(topic), want)
		}
	}
}
