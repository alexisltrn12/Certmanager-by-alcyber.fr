package server

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// MailSettings est le réglage SMTP fait dans l'interface ; il remplace celui de server.json.
type MailSettings struct {
	Off       bool   `json:"off"` // désactivé dans l'interface, même si server.json contient un réglage
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Security  string `json:"security"` // starttls | tls | none | auto (server.json : STARTTLS si proposé)
	User      string `json:"user"`
	PassEnc   string `json:"passEnc"`
	From      string `json:"from"`
	To        string `json:"to"`
	CA        string `json:"ca"` // autorité interne, en PEM
	Successes bool   `json:"successes"`
	FoundOff  bool   `json:"foundOff"` // pas d'alerte pour les certificats non gérés de SSL Discovery
	Days      []int  `json:"days"`

	AddressOff bool `json:"addressOff,omitempty"` // pas d'alerte quand un agent change d'adresse
}

const (
	netTimeout = 15 * time.Second
	mailLabel  = "smtp"
)

type alert struct {
	msg  string
	kind string // sorte d'e-mail ; les bonnes nouvelles ne partent que par e-mail, et si elles sont demandées
}

// mailConf renvoie le réglage en vigueur et son mot de passe, ou nil.
func (s *Server) mailConf() (*MailSettings, string, error) {
	if m := s.store.View().Mail; m != nil {
		if m.Off {
			return nil, "", nil
		}
		if m.PassEnc == "" {
			return m, "", nil
		}
		p, err := s.store.Unseal(m.PassEnc, mailLabel)
		return m, p, err
	}
	a := s.cfg.Alerts
	if a.SMTPHost == "" {
		return nil, "", nil
	}
	m := &MailSettings{Host: a.SMTPHost, Port: a.SMTPPort, Security: "auto", User: a.SMTPUser, From: a.MailFrom, To: a.MailTo, Days: a.Days}
	if m.Port == 0 {
		m.Port = 587
	}
	if m.Port == 465 {
		m.Security = "tls"
	}
	return m, a.SMTPPass, nil
}

func (s *Server) mailOn() bool {
	if m := s.store.View().Mail; m != nil {
		return !m.Off
	}
	return s.cfg.Alerts.SMTPHost != ""
}

func (s *Server) alertDays() []int {
	if m := s.store.View().Mail; m != nil && len(m.Days) > 0 {
		return m.Days
	}
	return s.cfg.Alerts.Days
}

// tlsConfig vérifie toujours le serveur ; ca ajoute une autorité interne à celles du système.
func tlsConfig(host, ca string) (*tls.Config, error) {
	c := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	if strings.TrimSpace(ca) == "" {
		return c, nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM([]byte(ca)) {
		return nil, bad("le certificat de l'autorité est illisible : collez-le au format PEM")
	}
	c.RootCAs = pool
	return c, nil
}

// cleanCA ne garde que les certificats : une clé privée collée par erreur n'est jamais enregistrée.
func cleanCA(ca string) (string, error) {
	if strings.TrimSpace(ca) == "" {
		return "", nil
	}
	var out bytes.Buffer
	for rest := []byte(ca); ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		if _, err := x509.ParseCertificate(b.Bytes); err != nil {
			return "", bad("le certificat de l'autorité est illisible")
		}
		pem.Encode(&out, &pem.Block{Type: b.Type, Bytes: b.Bytes})
	}
	if out.Len() == 0 {
		return "", bad("le certificat de l'autorité est illisible : collez-le au format PEM")
	}
	return out.String(), nil
}

// tlsHint explique l'erreur la plus courante avec un serveur interne.
func tlsHint(err error) error {
	var ua x509.UnknownAuthorityError
	var hn x509.HostnameError
	switch {
	case errors.As(err, &ua):
		return fmt.Errorf("le certificat du serveur vient d'une autorité inconnue. Si elle est interne, collez son certificat dans « Autorité interne » (%w)", err)
	case errors.As(err, &hn):
		return fmt.Errorf("le nom du serveur ne correspond pas à son certificat : utilisez le nom inscrit dedans (%w)", err)
	}
	return err
}

// loginAuth sert aux serveurs Microsoft, qui ne proposent pas toujours PLAIN.
type loginAuth struct{ user, pass string }

func (a loginAuth) Start(si *smtp.ServerInfo) (string, []byte, error) {
	if !si.TLS && !isLoopback(si.Name) {
		return "", nil, errors.New("connexion non chiffrée : le mot de passe n'est pas envoyé")
	}
	return "LOGIN", nil, nil
}

func (a loginAuth) Next(from []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	switch q := strings.ToLower(string(from)); {
	case strings.HasPrefix(q, "user"):
		return []byte(a.user), nil
	case strings.HasPrefix(q, "pass"):
		return []byte(a.pass), nil
	}
	return nil, errors.New("question inattendue du serveur SMTP")
}

func isLoopback(h string) bool { return h == "localhost" || h == "127.0.0.1" || h == "::1" }

func parseTo(to string) ([]*mail.Address, error) {
	to = strings.Trim(strings.ReplaceAll(to, ";", ","), ", \r\n\t")
	return mail.ParseAddressList(to)
}

func (s *Server) sendMail(m *MailSettings, pass string, texts *MailTexts, kind, msg string) error {
	from, err := mail.ParseAddress(m.From)
	if err != nil {
		return bad("adresse de l'expéditeur invalide")
	}
	if texts != nil && texts.FromName != "" {
		from.Name = texts.FromName
	}
	subject, text := texts.render(kind, msg, s.interfaceURL(), time.Now())
	to, err := parseTo(m.To)
	if err != nil {
		return bad("adresse de destinataire invalide")
	}
	tc, err := tlsConfig(m.Host, m.CA)
	if err != nil {
		return err
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(m.Host, fmt.Sprint(m.Port)), netTimeout)
	if err != nil {
		return fmt.Errorf("serveur SMTP injoignable : %w", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * netTimeout))
	if m.Security == "tls" {
		t := tls.Client(conn, tc)
		if err := t.Handshake(); err != nil {
			return tlsHint(err)
		}
		conn = t
	}
	c, err := smtp.NewClient(conn, m.Host)
	if err != nil {
		return fmt.Errorf("réponse inattendue du serveur SMTP (port ou chiffrement à vérifier) : %w", err)
	}
	defer c.Close()
	name := s.cfg.Hostnames[0]
	if ip := net.ParseIP(name); ip != nil {
		name = "[" + name + "]"
	}
	if err := c.Hello(name); err != nil {
		return err
	}
	if m.Security == "starttls" || m.Security == "auto" {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(tc); err != nil {
				return tlsHint(err)
			}
		} else if m.Security == "starttls" {
			return errors.New("ce serveur SMTP ne propose pas STARTTLS")
		}
	}
	if m.User != "" {
		ok, mechs := c.Extension("AUTH")
		if !ok {
			return errors.New("ce serveur SMTP ne propose pas d'identification sur ce port : laissez l'identifiant vide, ou changez de port ou de chiffrement")
		}
		var auth smtp.Auth = smtp.PlainAuth("", m.User, pass, m.Host)
		if l := strings.Fields(strings.ToUpper(mechs)); !slices.Contains(l, "PLAIN") && slices.Contains(l, "LOGIN") {
			auth = loginAuth{m.User, pass}
		}
		if err := c.Auth(auth); err != nil {
			return fmt.Errorf("identification refusée : %w", err)
		}
	}
	if err := c.Mail(from.Address); err != nil {
		return fmt.Errorf("expéditeur refusé : %w", err)
	}
	var names []string
	for _, t := range to {
		if err := c.Rcpt(t.Address); err != nil {
			return fmt.Errorf("destinataire %s refusé : %w", t.Address, err)
		}
		names = append(names, t.String())
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	domain := from.Address[strings.LastIndex(from.Address, "@")+1:]
	fmt.Fprintf(w, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\nAuto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n",
		from, strings.Join(names, ",\r\n "), mime.QEncoding.Encode("utf-8", subject), time.Now().Format(time.RFC1123Z), newID()+newID(), domain)
	q := quotedprintable.NewWriter(w)
	fmt.Fprintf(q, "%s\r\n", text)
	if err := q.Close(); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("message refusé : %w", err)
	}
	c.Quit() // le message est déjà accepté
	return nil
}

// ---- Réglage dans l'interface ----

type mailView struct {
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Security  string `json:"security"`
	User      string `json:"user"`
	HasPass   bool   `json:"hasPassword"`
	From      string `json:"from"`
	FromName  string `json:"fromName"`
	To        string `json:"to"`
	CA        string `json:"ca"`
	Successes bool   `json:"successes"`
	Found     bool   `json:"found"`
	Address   bool   `json:"address"`
	FromFile  bool   `json:"fromFile"`
}

func (s *Server) mailView() *mailView {
	m, pass, _ := s.mailConf()
	if m == nil {
		return nil
	}
	from, name := m.From, ""
	if a, err := mail.ParseAddress(m.From); err == nil {
		from, name = a.Address, a.Name
	}
	if t := s.store.View().MailTexts; t != nil && t.FromName != "" {
		name = t.FromName
	}
	return &mailView{m.Host, m.Port, m.Security, m.User, pass != "" || m.PassEnc != "", from, name, m.To, m.CA, m.Successes, !m.FoundOff, !m.AddressOff, s.store.View().Mail == nil}
}

func validHost(h string) bool {
	return h != "" && len(h) <= 253 && !strings.ContainsAny(h, " /\\@\r\n\t\"'<>")
}

// mailSave envoie un message d'essai et n'enregistre le réglage que s'il est accepté.
func (s *Server) mailSave(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Host, Security, User, Password, From, FromName, To, CA string
		Port                                                   int
		Successes, Found                                       bool
		Address                                                *bool // absent : une page ouverte avant la 1.20
		Days                                                   []int
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	m := &MailSettings{Host: strings.TrimSpace(in.Host), Port: in.Port, Security: in.Security, User: strings.TrimSpace(in.User),
		To: strings.TrimSpace(in.To), Successes: in.Successes, FoundOff: !in.Found,
		AddressOff: in.Address != nil && !*in.Address}
	if !validHost(m.Host) {
		return nil, bad("indiquez le nom du serveur SMTP, sans « https:// » ni port")
	}
	if m.Port < 1 || m.Port > 65535 {
		return nil, bad("le port doit être compris entre 1 et 65535")
	}
	if !slices.Contains([]string{"starttls", "tls", "none"}, m.Security) {
		return nil, bad("choisissez un type de chiffrement")
	}
	from, err := mail.ParseAddress(strings.TrimSpace(in.From))
	if err != nil {
		return nil, bad("adresse de l'expéditeur invalide")
	}
	m.From = from.Address
	name := strings.TrimSpace(in.FromName)
	if name == "" {
		name = from.Name // « Nom <adresse> » saisi dans le champ de l'adresse
	}
	if utf8.RuneCountInString(name) > 100 || strings.ContainsFunc(name, unicode.IsControl) {
		return nil, bad("nom de l'expéditeur invalide : 100 caractères au plus, sur une seule ligne")
	}
	texts := MailTexts{}
	if t := s.store.View().MailTexts; t != nil {
		texts = *t
	}
	texts.FromName = name
	if _, err := parseTo(m.To); err != nil {
		return nil, bad("adresse de destinataire invalide : séparez plusieurs adresses par des virgules")
	}
	if m.CA, err = cleanCA(in.CA); err != nil {
		return nil, err
	}
	for _, d := range in.Days {
		if d < 1 || d > 365 {
			return nil, bad("les rappels doivent être compris entre 1 et 365 jours")
		}
	}
	if m.Days = in.Days; len(m.Days) == 0 {
		return nil, bad("indiquez au moins un rappel avant l'expiration, par exemple 30")
	}
	pass := ""
	if m.User != "" {
		if m.Security == "none" && !isLoopback(m.Host) {
			return nil, bad("sans chiffrement, le mot de passe circulerait en clair : choisissez STARTTLS ou TLS, ou laissez l'identifiant vide")
		}
		if pass = in.Password; pass == "" {
			old, p, err := s.mailConf()
			if err != nil {
				return nil, err
			}
			// Le mot de passe enregistré ne part jamais vers un autre serveur que le sien.
			if old == nil || p == "" || old.Host != m.Host || old.Port != m.Port || old.User != m.User || old.CA != m.CA {
				return nil, bad("saisissez le mot de passe SMTP")
			}
			pass = p
		}
		m.PassEnc = s.store.Seal(pass, mailLabel)
	}
	if err := s.sendMail(m, pass, &texts, mailTest, testMessage); err != nil {
		return nil, bad("Rien n'a été enregistré, l'e-mail de test a échoué : %v", err)
	}
	if err := s.store.Update(func(d *DB) error {
		d.Mail = m
		if d.MailTexts == nil {
			d.MailTexts = &MailTexts{}
		}
		d.MailTexts.FromName = name
		return nil
	}); err != nil {
		return nil, err
	}
	s.eventBy(r, "info", "Notifications par e-mail réglées sur %s par %s", m.Host, s.who(r))
	return nil, nil
}

func (s *Server) mailDelete(_ http.ResponseWriter, r *http.Request) (any, error) {
	if err := s.store.Update(func(d *DB) error { d.Mail = &MailSettings{Off: true}; return nil }); err != nil {
		return nil, err
	}
	s.eventBy(r, "warn", "Notifications par e-mail désactivées par %s", s.who(r))
	return nil, nil
}
