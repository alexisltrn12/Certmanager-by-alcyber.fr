package server

import (
	"net/http"
	"net/mail"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Sortes d'e-mails. Chacune a son objet et son texte, modifiables dans l'interface.
const (
	mailAlert   = "alert"
	mailFound   = "found"
	mailSuccess = "success"
	mailTest    = "test"
)

type MailText struct {
	Subject string `json:"subject"`
	Body    string `json:"body"`
}

// MailTexts ne garde que ce qui a été changé : le reste suit les textes d'origine.
type MailTexts struct {
	FromName string              `json:"fromName"`
	Texts    map[string]MailText `json:"texts"`
}

const plainBody = "{message}\n\n{lien}"

var defaultTexts = map[string]MailText{
	mailAlert:   {"Alerte certificats", plainBody},
	mailFound:   {"Certificats non gérés bientôt expirés", plainBody},
	mailSuccess: {"Certificat à jour", plainBody},
	mailTest:    {"Certmanager : e-mail de test", plainBody},
}

// Exemples envoyés depuis « Personnaliser les e-mails ».
var sampleMessages = map[string]string{
	mailAlert:   "Exemple : Le certificat www.exemple.fr expire le 31/12/2030 (14 jours restants)",
	mailFound:   "Exemple :\n\nwww.exemple.fr : expire le 31/12/2030 (14 jours restants)\n  Émis par Autorité d'exemple\n  SRV-EXEMPLE : port 443 (nginx)",
	mailSuccess: "Exemple : Nouvelle version de www.exemple.fr, valable jusqu'au 31/12/2030 (1 déploiement(s) à faire)",
	mailTest:    testMessage,
}

const testMessage = "Ce message confirme que Certmanager peut vous envoyer ses notifications."

func (t *MailTexts) of(kind string) MailText {
	out := defaultTexts[kind]
	if t != nil {
		if x := t.Texts[kind]; x.Subject != "" {
			out.Subject = x.Subject
		}
		if x := t.Texts[kind]; x.Body != "" {
			out.Body = x.Body
		}
	}
	return out
}

// render remplit les repères en une seule passe : un message qui en contient reste tel quel.
func (t *MailTexts) render(kind, msg, link string, now time.Time) (subject, body string) {
	x := t.of(kind)
	r := strings.NewReplacer("{message}", msg, "{lien}", link, "{date}", now.Format("02/01/2006 à 15:04"))
	subject = strings.Join(strings.Fields(r.Replace(x.Subject)), " ")
	if utf8.RuneCountInString(subject) > 200 {
		subject = string([]rune(subject)[:199]) + "…"
	}
	return subject, r.Replace(x.Body)
}

type mailTextsView struct {
	FromName string              `json:"fromName"`
	Texts    map[string]MailText `json:"texts"`
	Defaults map[string]MailText `json:"defaults"`
}

func (s *Server) mailTextsView() *mailTextsView {
	m, _, _ := s.mailConf()
	if m == nil {
		return nil
	}
	t := s.store.View().MailTexts
	v := &mailTextsView{Texts: map[string]MailText{}, Defaults: defaultTexts}
	for k := range defaultTexts {
		v.Texts[k] = t.of(k)
	}
	if t != nil {
		v.FromName = t.FromName
	}
	if a, err := mail.ParseAddress(m.From); err == nil && v.FromName == "" {
		v.FromName = a.Name
	}
	return v
}

func readMailTexts(fromName string, texts map[string]MailText) (*MailTexts, error) {
	out := &MailTexts{FromName: strings.TrimSpace(fromName), Texts: map[string]MailText{}}
	if utf8.RuneCountInString(out.FromName) > 100 || strings.ContainsFunc(out.FromName, unicode.IsControl) {
		return nil, bad("nom de l'expéditeur invalide : 100 caractères au plus, sur une seule ligne")
	}
	for k, def := range defaultTexts {
		x := MailText{strings.TrimSpace(texts[k].Subject), strings.TrimSpace(strings.ReplaceAll(texts[k].Body, "\r\n", "\n"))}
		if utf8.RuneCountInString(x.Subject) > 200 || strings.ContainsFunc(x.Subject, unicode.IsControl) {
			return nil, bad("objet invalide : 200 caractères au plus, sur une seule ligne")
		}
		if utf8.RuneCountInString(x.Body) > 5000 {
			return nil, bad("texte trop long : 5000 caractères au plus")
		}
		if x.Body != "" && !strings.Contains(x.Body, "{message}") {
			return nil, bad("gardez {message} dans chaque texte : c'est là que s'écrit l'alerte")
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

// mailTextsSave enregistre les textes ou, si une sorte est indiquée dans « sample », en envoie seulement un exemple.
func (s *Server) mailTextsSave(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		FromName string
		Texts    map[string]MailText
		Sample   string
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	t, err := readMailTexts(in.FromName, in.Texts)
	if err != nil {
		return nil, err
	}
	if in.Sample != "" {
		m, pass, err := s.mailConf()
		if err != nil {
			return nil, err
		}
		msg, ok := sampleMessages[in.Sample]
		if m == nil || !ok {
			return nil, bad("aucune alerte n'est configurée")
		}
		if err := s.sendMail(m, pass, t, in.Sample, msg); err != nil {
			return nil, bad("l'exemple n'est pas parti : %v", err)
		}
		return nil, nil
	}
	if err := s.store.Update(func(d *DB) error { d.MailTexts = t; return nil }); err != nil {
		return nil, err
	}
	s.event("info", "Textes des e-mails modifiés par %s", s.who(r))
	return nil, nil
}
