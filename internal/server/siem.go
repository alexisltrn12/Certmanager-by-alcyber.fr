package server

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"certmanager/internal/proto"
)

// Le journal part vers un SIEM en syslog. La file d'attente est audit.log lui-même : la base retient jusqu'où
// il a été envoyé, donc ni une panne du SIEM ni un redémarrage ne font perdre d'événement.

// SIEMSettings est le réglage fait dans l'interface.
type SIEMSettings struct {
	Host    string `json:"host"`
	Port    int    `json:"port"`
	Proto   string `json:"proto"`   // tls | tcp | udp
	Format  string `json:"format"`  // json | cef | text
	Header  string `json:"header"`  // rfc3164 | rfc5424
	Framing string `json:"framing"` // lf | octets : séparation des messages en TCP et TLS
	CA      string `json:"ca"`
	// Le récepteur ferme la connexion une fois tout lu, constaté au moment du réglage : son silence est alors un échec.
	Confirms bool `json:"confirms"`
}

const (
	siemBatch      = 200     // événements par connexion
	siemChunk      = 1 << 20 // octets lus à la fois
	siemDial       = 5 * time.Second
	siemWrite      = 10 * time.Second
	siemConfirm    = 5 * time.Second
	siemRetryMin   = 5 * time.Second
	siemRetryMax   = time.Minute
	siemAlertAfter = 10 * time.Minute
	siemFacility   = 13 // « log audit »
)

var errUnconfirmed = errors.New("le SIEM n'a pas confirmé la réception : les événements seront renvoyés")

type siemState struct {
	wake chan struct{}
	send sync.Mutex // un seul envoi à la fois, et pas pendant un changement de réglage

	mu       sync.Mutex
	lastSent time.Time
	since    time.Time // début de la panne en cours
	err      string
	alerted  bool
}

func (x *siemState) signal() {
	select {
	case x.wake <- struct{}{}:
	default:
	}
}

func (x *siemState) reset() {
	x.mu.Lock()
	x.lastSent, x.since, x.err, x.alerted = time.Time{}, time.Time{}, "", false
	x.mu.Unlock()
}

func (x *siemState) failing() bool { x.mu.Lock(); defer x.mu.Unlock(); return x.err != "" }

// siemResult note l'issue d'un envoi, et prévient quand une panne dure puis quand elle se termine.
func (s *Server) siemResult(host string, err error) {
	x := s.siem
	x.mu.Lock()
	lost, back := false, false
	if err != nil {
		if x.err == "" {
			x.since = time.Now()
		}
		x.err = err.Error()
		if lost = !x.alerted && time.Since(x.since) >= siemAlertAfter; lost {
			x.alerted = true
		}
	} else {
		back = x.alerted
		x.lastSent, x.since, x.err, x.alerted = time.Now(), time.Time{}, "", false
	}
	x.mu.Unlock()
	if lost {
		s.event("error", "Le SIEM %s ne reçoit plus le journal : %v", host, err)
	}
	if back {
		s.event("info", "Le SIEM %s reçoit de nouveau le journal", host)
	}
}

func (s *Server) siemRun(ctx context.Context) {
	wait := siemRetryMin
	for ctx.Err() == nil {
		more, err := s.siemSend(ctx)
		if err == nil && more {
			continue
		}
		wake, pause := s.siem.wake, siemRetryMax
		if err != nil { // les nouveaux événements n'accélèrent pas les essais
			wake, pause = nil, wait
			wait = min(2*wait, siemRetryMax)
		} else {
			wait = siemRetryMin
		}
		select {
		case <-ctx.Done():
		case <-wake:
		case <-time.After(pause):
		}
	}
}

// siemSend envoie la suite du journal. more indique qu'il en reste.
func (s *Server) siemSend(ctx context.Context) (more bool, err error) {
	s.siem.send.Lock()
	defer s.siem.send.Unlock()
	db := s.store.View()
	c := db.SIEM
	if c == nil {
		return false, nil
	}
	lines, next, more, err := readAudit(s.audit, db.SIEMPos)
	if err == nil && len(lines) > 0 {
		var confirmed bool
		confirmed, err = c.deliver(ctx, s.siemMessages(c, lines))
		if err == nil && c.Confirms && !confirmed {
			err = errUnconfirmed
		}
	}
	if ctx.Err() != nil { // arrêt du serveur : la suite partira au prochain démarrage
		return false, ctx.Err()
	}
	if err == nil && next != db.SIEMPos {
		err = s.store.Update(func(d *DB) error { d.SIEMPos = next; return nil })
	}
	if err != nil || len(lines) > 0 {
		s.siemResult(c.Host, err)
	}
	return more, err
}

// readAudit lit les lignes complètes à partir de pos. Un fichier plus court que pos a été vidé : on repart du début.
func readAudit(f *os.File, pos int64) (lines [][]byte, next int64, more bool, err error) {
	st, err := f.Stat()
	if err != nil {
		return nil, pos, false, err
	}
	if pos > st.Size() {
		pos = 0
	}
	b := make([]byte, min(st.Size()-pos, siemChunk))
	if _, err := io.ReadFull(io.NewSectionReader(f, pos, int64(len(b))), b); err != nil {
		return nil, pos, false, err
	}
	next = pos
	for len(lines) < siemBatch && len(b) > 0 {
		i := bytes.IndexByte(b, '\n')
		if i < 0 {
			if len(lines) > 0 || len(b) < siemChunk {
				break // fin de ligne pas encore écrite, ou à lire au tour suivant
			}
			i = len(b) - 1 // ligne démesurée : envoyée raccourcie plutôt que de bloquer les suivantes
		}
		if line := bytes.TrimSpace(b[:i+1]); len(line) > 0 {
			lines = append(lines, line)
		}
		next += int64(i + 1)
		b = b[i+1:]
	}
	return lines, next, next > pos && next < st.Size(), nil
}

// ---- Mise en forme ----

func (s *Server) siemMessages(c *SIEMSettings, lines [][]byte) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		var e auditLine
		if json.Unmarshal(l, &e) != nil || e.Message == "" {
			// Une ligne abîmée, par exemple par un disque plein, est transmise telle quelle.
			e = auditLine{Event: Event{At: time.Now().UTC(), Level: "warn", Message: string(l)}}
		}
		out[i] = c.format(s.cfg.Hostnames[0], e)
	}
	return out
}

// oneLine empêche une valeur venue de l'extérieur de créer un faux événement dans le SIEM.
func oneLine(v string, limit int) string {
	v = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(v, "?"))
	if len(v) > limit {
		v = clip(v, limit) + "…"
	}
	return v
}

func (c *SIEMSettings) format(host string, e auditLine) string {
	limit := 4000
	if c.Proto == "udp" {
		limit = 700 // un datagramme trop long serait découpé ou perdu
	}
	e.Message = oneLine(e.Message, limit)
	fields := map[string]string{}
	for k, v := range e.Fields {
		if v = oneLine(v, 200); v != "" {
			fields[k] = v
		}
	}
	e.Fields = fields
	e.Code = cmp.Or(e.Code, "other")

	severity := map[string]int{"error": 3, "warn": 4}[e.Level]
	if severity == 0 {
		severity = 6
	}
	pri := siemFacility*8 + severity
	host = strings.Map(func(r rune) rune {
		if r <= ' ' || r > '~' {
			return '-'
		}
		return r
	}, host)
	body, tag := "", "certmanager: "
	switch c.Format {
	case "json":
		body = e.json()
	case "cef":
		body, tag = e.cef(), "" // la norme CEF place « CEF: » juste après le nom de machine
	default:
		body = e.text()
	}
	if c.Header == "rfc5424" {
		return fmt.Sprintf("<%d>1 %s %s certmanager - %s - %s", pri, e.At.UTC().Format("2006-01-02T15:04:05.000Z"), host, e.Code, body)
	}
	return fmt.Sprintf("<%d>%s %s %s%s", pri, e.At.Local().Format(time.Stamp), host, tag, body)
}

func (e auditLine) json() string {
	m := map[string]string{}
	maps.Copy(m, e.Fields)
	maps.Copy(m, map[string]string{"app": "certmanager", "version": proto.AgentVersion, "at": e.At.UTC().Format(time.RFC3339Nano),
		"level": e.Level, "event": e.Code, "message": e.Message})
	if e.ID != "" {
		m["id"] = e.ID
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.Encode(m)
	return strings.TrimSpace(b.String())
}

func (e auditLine) text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s event=%s", e.Message, e.Code)
	for _, k := range slices.Sorted(maps.Keys(e.Fields)) {
		fmt.Fprintf(&b, " %s=%q", k, e.Fields[k])
	}
	return b.String()
}

var (
	cefHeader = strings.NewReplacer(`\`, `\\`, `|`, `\|`)
	cefValue  = strings.NewReplacer(`\`, `\\`, `=`, `\=`)
	// Champs sans équivalent dans la norme : emplacements libres, avec leur nom à côté.
	cefCustom = []string{"certificate", "api_key", "source", "role", "account"}
)

func (e auditLine) cef() string {
	sev := map[string]int{"error": 8, "warn": 5}[e.Level]
	if sev == 0 {
		sev = 2
	}
	var b strings.Builder
	fmt.Fprintf(&b, "CEF:0|alcyber.fr|Certmanager|%s|%s|%s|%d|rt=%d", proto.AgentVersion, cefHeader.Replace(e.Code), cefHeader.Replace(e.Code), sev, e.At.UnixMilli())
	put := func(k, v string) {
		if v != "" {
			fmt.Fprintf(&b, " %s=%s", k, cefValue.Replace(v))
		}
	}
	put("externalId", e.ID)
	if _, err := netip.ParseAddr(e.Fields["srcip"]); err == nil {
		put("src", e.Fields["srcip"])
	}
	put("suser", e.Fields["user"])
	put("dhost", e.Fields["server"])
	put("reason", e.Fields["reason"])
	for i, k := range cefCustom {
		if v := e.Fields[k]; v != "" {
			put(fmt.Sprintf("cs%dLabel", i+1), k)
			put(fmt.Sprintf("cs%d", i+1), v)
		}
	}
	put("msg", e.Message)
	return b.String()
}

// ---- Transport ----

// deliver envoie les messages. Syslog n'a pas d'accusé de réception : en TCP et TLS, on termine la connexion et on attend
// que le récepteur la ferme à son tour, ce qu'il fait après avoir tout lu. confirmed dit s'il l'a fait.
func (c *SIEMSettings) deliver(ctx context.Context, msgs []string) (confirmed bool, err error) {
	network := "tcp"
	if c.Proto == "udp" {
		network = "udp"
	}
	conn, err := (&net.Dialer{Timeout: siemDial}).DialContext(ctx, network, net.JoinHostPort(c.Host, fmt.Sprint(c.Port)))
	if err != nil {
		return false, fmt.Errorf("SIEM injoignable : %w", err)
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	conn.SetDeadline(time.Now().Add(siemWrite))
	if c.Proto == "udp" {
		for _, m := range msgs {
			if _, err := conn.Write([]byte(m)); err != nil {
				return false, fmt.Errorf("envoi au SIEM interrompu : %w", err)
			}
		}
		// Seul retour possible en UDP : la machine répond qu'aucun service n'écoute sur ce port.
		conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		var ne net.Error
		if _, err := conn.Read(make([]byte, 1)); err != nil && !(errors.As(err, &ne) && ne.Timeout()) {
			return false, fmt.Errorf("SIEM injoignable : %w", err)
		}
		return false, nil
	}
	raw := conn.(*net.TCPConn)
	if c.Proto == "tls" {
		tc, err := tlsConfig(c.Host, c.CA)
		if err != nil {
			return false, err
		}
		t := tls.Client(conn, tc)
		if err := t.HandshakeContext(ctx); err != nil {
			return false, tlsHint(err)
		}
		conn = t
	}
	var b bytes.Buffer
	for _, m := range msgs {
		if c.Framing == "octets" {
			fmt.Fprintf(&b, "%d %s", len(m), m)
		} else {
			b.WriteString(m + "\n")
		}
	}
	if _, err := conn.Write(b.Bytes()); err != nil {
		return false, fmt.Errorf("envoi au SIEM interrompu : %w", err)
	}
	if t, ok := conn.(*tls.Conn); ok {
		if err := t.CloseWrite(); err != nil {
			return false, fmt.Errorf("envoi au SIEM interrompu : %w", err)
		}
	}
	if err := raw.CloseWrite(); err != nil {
		return false, fmt.Errorf("envoi au SIEM interrompu : %w", err)
	}
	conn.SetReadDeadline(time.Now().Add(siemConfirm))
	_, err = io.Copy(io.Discard, io.LimitReader(conn, 1<<20))
	var ne net.Error
	switch {
	case err == nil, errors.Is(err, io.ErrUnexpectedEOF): // en TLS, certains récepteurs ferment sans prévenir
		return true, nil
	case errors.As(err, &ne) && ne.Timeout():
		return false, nil
	}
	return false, fmt.Errorf("envoi au SIEM interrompu : %w", err)
}

// ---- Réglage dans l'interface ----

type siemView struct {
	*SIEMSettings
	LastSent *time.Time `json:"lastSent"`
	Since    *time.Time `json:"since"`
	Error    string     `json:"error"`
	Waiting  int        `json:"waiting"`
}

func (s *Server) siemView(db *DB) *siemView {
	if db.SIEM == nil {
		return nil
	}
	v := &siemView{SIEMSettings: db.SIEM}
	s.siem.mu.Lock()
	v.Error = s.siem.err
	if t := s.siem.lastSent; !t.IsZero() {
		v.LastSent = &t
	}
	if t := s.siem.since; !t.IsZero() {
		v.Since = &t
	}
	s.siem.mu.Unlock()
	if v.Error != "" {
		v.Waiting = countLines(s.audit, db.SIEMPos)
	}
	return v
}

func countLines(f *os.File, pos int64) (n int) {
	if st, err := f.Stat(); err != nil || pos > st.Size() {
		pos = 0
	}
	r, b := io.NewSectionReader(f, pos, 1<<62), make([]byte, 64<<10)
	for {
		k, err := r.Read(b)
		n += bytes.Count(b[:k], []byte{'\n'})
		if err != nil {
			return n
		}
	}
}

// siemSave envoie un événement d'essai et n'enregistre le réglage que si l'envoi réussit.
func (s *Server) siemSave(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in SIEMSettings
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	in.Host, in.Confirms = strings.TrimSpace(in.Host), false
	if !validHost(in.Host) {
		return nil, bad("indiquez le nom ou l'adresse du SIEM, sans « https:// » ni port")
	}
	if in.Port < 1 || in.Port > 65535 {
		return nil, bad("le port doit être compris entre 1 et 65535")
	}
	if !slices.Contains([]string{"tls", "tcp", "udp"}, in.Proto) || !slices.Contains([]string{"json", "cef", "text"}, in.Format) ||
		!slices.Contains([]string{"rfc3164", "rfc5424"}, in.Header) || !slices.Contains([]string{"lf", "octets"}, in.Framing) {
		return nil, bad("réglage du SIEM incomplet")
	}
	var err error
	if in.Proto != "tls" {
		in.CA = ""
	} else if in.CA, err = cleanCA(in.CA); err != nil {
		return nil, err
	}
	test := auditLine{Event: Event{At: time.Now().UTC(), Level: "info", Message: "Événement d'essai de Certmanager"}, ID: newID(), Code: "siem.test",
		Fields: map[string]string{"srcip": clientIP(r)}}
	confirmed, err := in.deliver(r.Context(), []string{in.format(s.cfg.Hostnames[0], test)})
	if err != nil {
		return nil, bad("Rien n'a été enregistré, l'envoi d'essai a échoué : %v", err)
	}
	in.Confirms = confirmed

	st, err := s.audit.Stat()
	if err != nil {
		return nil, err
	}
	// Noté avant le changement : le SIEM précédent, s'il y en a un, apprend ainsi pourquoi il ne reçoit plus rien.
	s.eventBy(r, "warn", "Envoi du journal vers le SIEM %s réglé par %s", in.Host, s.who(r))
	s.siemFlush(r.Context())
	s.siem.send.Lock()
	err = s.store.Update(func(d *DB) error {
		if d.SIEM == nil {
			d.SIEMPos = st.Size() // l'historique n'est pas envoyé
		}
		d.SIEM = &in
		return nil
	})
	s.siem.reset()
	s.siem.send.Unlock()
	if err != nil {
		return nil, err
	}
	s.siemFlush(r.Context())
	return map[string]bool{"confirmed": confirmed}, nil
}

func (s *Server) siemDelete(_ http.ResponseWriter, r *http.Request) (any, error) {
	c := s.store.View().SIEM
	if c == nil {
		return nil, nil
	}
	// Couper l'envoi est ce que ferait un intrus : le SIEM doit être le premier à le savoir.
	s.eventBy(r, "warn", "Envoi du journal vers le SIEM %s désactivé par %s", c.Host, s.who(r))
	s.siemFlush(r.Context())
	s.siem.send.Lock()
	defer s.siem.send.Unlock()
	defer s.siem.reset()
	return nil, s.store.Update(func(d *DB) error { d.SIEM, d.SIEMPos = nil, 0; return nil })
}

// siemFlush envoie tout de suite ce qui attend, sans insister si le SIEM est en panne.
func (s *Server) siemFlush(ctx context.Context) {
	if s.siem.failing() {
		return
	}
	for range 10 {
		more, err := s.siemSend(ctx)
		if err != nil {
			log.Printf("SIEM : %v", err)
		}
		if err != nil || !more {
			return
		}
	}
}
