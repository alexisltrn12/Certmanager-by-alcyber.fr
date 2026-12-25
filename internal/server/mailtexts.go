package server

import (
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// mailTest désigne l'e-mail de test : il a son modèle, mais ce n'est pas un sujet à cocher.
const mailTest = "test"

type MailText struct {
	Subject string `json:"subject"`
	Body    string `json:"body"`
}

// MailTexts ne garde que ce qui a été changé, par sujet : le reste suit les textes d'origine.
type MailTexts struct {
	FromName string              `json:"fromName"`
	Texts    map[string]MailText `json:"texts"`
}

const plainBody = "{message}\n\n{lien}"

const testMessage = "Ce message confirme que Certmanager peut vous envoyer ses notifications."

// mailTemplate décrit un e-mail : son objet d'origine, ses repères en plus de {message}, {lien} et {date}, et un exemple.
type mailTemplate struct {
	subject string
	marks   []string
	sample  string
}

var mailTemplates = map[string]mailTemplate{
	aboutRenew: {"Renouvellement en échec", []string{"certificat", "raison", "essai"},
		"Échec de l'émission de www.exemple.fr : délai dépassé. Prochain essai le 01/12 à 09:00"},
	aboutInstall: {"Installation en échec", []string{"certificat", "serveur", "raison"},
		"Échec de l'installation de www.exemple.fr sur SRV-EXEMPLE : délai dépassé"},
	aboutExpiry: {"Certificat bientôt expiré", []string{"certificat", "expiration", "jours"},
		"Le certificat www.exemple.fr expire le 31/12/2030 (14 jours restants)"},
	aboutFound: {"Certificats non gérés bientôt expirés", []string{"certificat"},
		"www.exemple.fr : expire le 31/12/2030 (14 jours restants)\n  Émis par Autorité d'exemple\n  SRV-EXEMPLE : port 443 (nginx)"},
	aboutOffline: {"Serveur muet", []string{"serveur"},
		"Le serveur SRV-EXEMPLE ne répond plus depuis plus d'une heure"},
	aboutAddress: {"Nouvelle adresse d'un serveur", []string{"serveur", "adresse", "ancienne_adresse"},
		"Le serveur SRV-EXEMPLE se connecte depuis une nouvelle adresse : 192.0.2.10 au lieu de 192.0.2.5."},
	aboutClone: {"Copie d'un serveur bloquée", []string{"serveur", "machine", "adresse"},
		"Une autre machine (SRV-COPIE, 192.0.2.10) utilise l'accès du serveur SRV-EXEMPLE. Elle est bloquée et ne reçoit aucun certificat."},
	aboutBackup: {"Sauvegarde en échec", []string{"raison"},
		"Aucune sauvegarde n'a réussi depuis 3 essais : délai dépassé"},
	aboutUpdate: {"Mise à jour en échec", []string{"serveur", "version", "raison"},
		"Échec de la mise à jour de l'agent de SRV-EXEMPLE : délai dépassé"},
	aboutSystem: {"Problème sur Certmanager", nil,
		"Le SIEM siem.exemple.fr ne reçoit plus le journal : délai dépassé"},
	aboutRenewed: {"Certificat renouvelé", []string{"certificat", "expiration"},
		"Nouvelle version de www.exemple.fr, valable jusqu'au 31/12/2030 (1 déploiement(s) à faire)"},
	aboutInstalled: {"Certificat installé", []string{"certificat", "serveur"},
		"www.exemple.fr installé sur SRV-EXEMPLE"},
	aboutUpdated: {"Certmanager est à jour", []string{"version"},
		"Mise à jour de Certmanager en version 2.0.0 réussie"},
	mailTest: {"Certmanager : e-mail de test", nil, testMessage},
}

// sampleValues donne tous les repères propres à un sujet, avec leur valeur dans les exemples.
var sampleValues = map[string]string{
	"certificat": "www.exemple.fr", "serveur": "SRV-EXEMPLE", "raison": "délai dépassé", "essai": "01/12 à 09:00",
	"expiration": "31/12/2030", "jours": "14", "adresse": "192.0.2.10", "ancienne_adresse": "192.0.2.5", "machine": "SRV-COPIE", "version": "2.0.0",
}

var markRe = regexp.MustCompile(`\{([\p{L}\p{N}_]+)\}`)

func (t mailTemplate) text() MailText { return MailText{t.subject, plainBody} }

func (t mailTemplate) example() (values map[string]string) {
	values = map[string]string{}
	for _, m := range t.marks {
		values[m] = sampleValues[m]
	}
	return values
}

// legacyKind donne la sorte d'e-mail dont dépendait ce sujet jusqu'à la 1.31. Celles de « found » et « test » n'ont pas changé.
func legacyKind(topic string) string {
	switch {
	case topic == aboutFound || topic == mailTest:
		return topic
	case goodNews(topic):
		return "success"
	}
	return "alert"
}

func (t *MailTexts) of(topic string) MailText {
	out := mailTemplates[topic].text()
	if t == nil {
		return out
	}
	for _, k := range []string{legacyKind(topic), topic} {
		if x := t.Texts[k]; x.Subject != "" {
			out.Subject = x.Subject
		}
		if x := t.Texts[k]; x.Body != "" {
			out.Body = x.Body
		}
	}
	return out
}

// render remplit les repères en une seule passe : un message qui en contient reste tel quel.
// Un repère peut manquer pour cette alerte précise : le texte d'origine part alors, plutôt qu'une phrase à trous.
func (t *MailTexts) render(n alert, link string, now time.Time) (subject, body string) {
	values := map[string]string{"message": n.msg, "lien": link, "date": now.Format("02/01/2006 à 15:04")}
	for k, v := range n.values {
		values[k] = v
	}
	fill := func(text, origin string) string {
		for _, m := range markRe.FindAllStringSubmatch(text, -1) {
			if _, known := sampleValues[m[1]]; known && values[m[1]] == "" {
				text = origin
				break
			}
		}
		return markRe.ReplaceAllStringFunc(text, func(m string) string {
			if v, ok := values[m[1:len(m)-1]]; ok {
				return v
			}
			return m
		})
	}
	x, origin := t.of(n.topic), mailTemplates[n.topic].text()
	subject = strings.Join(strings.Fields(fill(x.Subject, origin.Subject)), " ")
	if utf8.RuneCountInString(subject) > 200 {
		subject = string([]rune(subject)[:199]) + "…"
	}
	return subject, fill(x.Body, origin.Body)
}

type mailTextView struct {
	MailText
	Default MailText          `json:"default"`
	Sample  string            `json:"sample"`
	Marks   []string          `json:"marks"`
	Values  map[string]string `json:"values"`
}

func (s *Server) mailTextsView() map[string]mailTextView {
	m, _, _ := s.mailConf()
	if m == nil {
		return nil
	}
	texts, out := s.store.View().MailTexts, map[string]mailTextView{}
	for k, t := range mailTemplates {
		out[k] = mailTextView{texts.of(k), t.text(), t.sample, append([]string{}, t.marks...), t.example()}
	}
	return out
}

// readMailTexts vérifie les modèles reçus. Un sujet absent garde le sien, un texte vide reprend celui d'origine.
func readMailTexts(old *MailTexts, texts map[string]MailText) (*MailTexts, error) {
	out := &MailTexts{Texts: map[string]MailText{}}
	if old != nil {
		out.FromName = old.FromName // réglé avec l'adresse, dans « Notifications par e-mail »
	}
	for k, t := range mailTemplates {
		def := t.text()
		x, ok := texts[k]
		if !ok {
			x = old.of(k)
		}
		x = MailText{strings.TrimSpace(x.Subject), strings.TrimSpace(strings.ReplaceAll(x.Body, "\r\n", "\n"))}
		if utf8.RuneCountInString(x.Subject) > 200 || strings.ContainsFunc(x.Subject, unicode.IsControl) {
			return nil, bad("objet invalide : 200 caractères au plus, sur une seule ligne")
		}
		if utf8.RuneCountInString(x.Body) > 5000 {
			return nil, bad("texte trop long : 5000 caractères au plus")
		}
		if ok {
			if err := t.check(x); err != nil {
				return nil, err
			}
		}
		if x.Subject == def.Subject {
			x.Subject = ""
		}
		if x.Body == def.Body {
			x.Body = ""
		}
		if x != (MailText{}) {
			out.Texts[k] = x
		}
	}
	return out, nil
}

func (t mailTemplate) check(x MailText) error {
	about := x.Subject
	if about == "" {
		about = t.subject
	}
	for _, m := range markRe.FindAllStringSubmatch(x.Subject+"\n"+x.Body, -1) {
		if !slices.Contains(append([]string{"message", "lien", "date"}, t.marks...), m[1]) {
			return bad("e-mail « %s » : le repère %s n'existe pas pour cette notification", about, m[0])
		}
	}
	says := func(m string) bool { return strings.Contains(x.Body, "{"+m+"}") }
	if x.Body != "" && !says("message") && !slices.ContainsFunc(t.marks, says) {
		return bad("e-mail « %s » : gardez dans le texte {message}, ou un repère qui dit de quoi il s'agit", about)
	}
	return nil
}

// mailTextsSave enregistre les textes ou, si un sujet est indiqué dans « sample », en envoie seulement un exemple.
func (s *Server) mailTextsSave(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Texts  map[string]MailText
		Sample string
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	t, err := readMailTexts(s.store.View().MailTexts, in.Texts)
	if err != nil {
		return nil, err
	}
	if in.Sample != "" {
		m, pass, err := s.mailConf()
		if err != nil {
			return nil, err
		}
		x, ok := mailTemplates[in.Sample]
		if m == nil || !ok {
			return nil, bad("aucune alerte n'est configurée")
		}
		if err := s.sendMail(m, pass, t, alert{in.Sample, "Exemple : " + x.sample, x.example()}); err != nil {
			return nil, bad("l'exemple n'est pas parti : %v", err)
		}
		return nil, nil
	}
	if err := s.store.Update(func(d *DB) error { d.MailTexts = t; return nil }); err != nil {
		return nil, err
	}
	s.eventBy(r, "info", "Textes des e-mails modifiés par %s", s.who(r))
	return nil, nil
}
