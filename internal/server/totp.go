package server

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"rsc.io/qr"
)

// TOTPSettings est la double authentification d'un compte : facultative pour le compte administrateur
// local, exigée pour ceux de l'annuaire.
type TOTPSettings struct {
	SecretEnc string   `json:"secretEnc"`
	LastStep  int64    `json:"lastStep"` // un code déjà accepté ne sert pas deux fois
	Recovery  []string `json:"recovery"` // empreintes des codes de secours restants
}

const (
	totpLabel     = "totp"
	totpPeriod    = 30
	recoveryCount = 10
	setupTTL      = 15 * time.Minute
)

var (
	b32         = base32.StdEncoding.WithPadding(base32.NoPadding)
	errTOTPCode = httpError{403, "code incorrect ou déjà utilisé : attendez le code suivant et réessayez"}
)

// totpCode suit la RFC 6238 (SHA-1, 6 chiffres), seul réglage accepté par toutes les applications.
func totpCode(secret []byte, step int64) string {
	m := hmac.New(sha1.New, secret)
	binary.Write(m, binary.BigEndian, step)
	h := m.Sum(nil)
	n := binary.BigEndian.Uint32(h[h[19]&15:]) & 0x7fffffff
	return fmt.Sprintf("%06d", n%1_000_000)
}

// totpMatch renvoie la période du code, ou 0. Une horloge décalée de 30 secondes est tolérée.
func totpMatch(secret []byte, code string, now time.Time, after int64) int64 {
	cur := now.Unix() / totpPeriod
	for _, st := range []int64{cur, cur - 1, cur + 1} {
		if st > after && hmac.Equal([]byte(totpCode(secret, st)), []byte(code)) {
			return st
		}
	}
	return 0
}

func cleanCode(c string) string {
	return strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "\t", "").Replace(c))
}

func newRecovery() (codes, hashes []string) {
	for range recoveryCount {
		c := b32.EncodeToString(randBytes(10)) // 80 bits, 16 caractères
		codes = append(codes, c[:4]+"-"+c[4:8]+"-"+c[8:12]+"-"+c[12:])
		hashes = append(hashes, hashToken(c))
	}
	return codes, hashes
}

// totpKey lie un secret, et le compteur d'essais, à son compte.
func totpKey(account string) string {
	if account == "" {
		return totpLabel
	}
	return totpLabel + ":" + account
}

// verifyCode accepte un code de l'application ou un code de secours, et le consomme.
func (s *Server) verifyCode(r *http.Request, account, code string) error {
	t := s.store.View().totp(account)
	if t == nil {
		return errTOTPCode
	}
	// Les essais de code sont comptés pour le compte entier : changer d'adresse IP ne donne pas d'essais en plus.
	limiter := totpKey(account)
	if !s.auth.allowed(limiter) {
		return httpError{429, "trop de codes refusés : réessayez dans 15 minutes"}
	}
	raw, err := s.store.Unseal(t.SecretEnc, totpKey(account))
	if err != nil {
		return err
	}
	code = cleanCode(code)
	left := -1
	err = s.store.Update(func(d *DB) error {
		t := d.totp(account)
		if t == nil {
			return errTOTPCode
		}
		if st := totpMatch([]byte(raw), code, time.Now(), t.LastStep); st > 0 {
			t.LastStep = st
			return nil
		}
		i := slices.Index(t.Recovery, hashToken(code))
		if i < 0 {
			return errTOTPCode
		}
		t.Recovery = slices.Delete(t.Recovery, i, i+1)
		left = len(t.Recovery)
		return nil
	})
	if errors.Is(err, errTOTPCode) {
		s.eventBy(r, "warn", "Code de double authentification refusé pour %s depuis %s", s.accountName(account), clientIP(r))
	}
	if err != nil {
		return err
	}
	s.auth.forgive(limiter)
	if left >= 0 {
		s.eventBy(r, "warn", "Code de secours utilisé par %s depuis %s, il en reste %d", s.accountName(account), clientIP(r), left)
	}
	return nil
}

func totpView(db *DB, account string) map[string]any {
	t := db.totp(account)
	if t == nil {
		return nil
	}
	return map[string]any{"recovery": len(t.Recovery)}
}

// totpSetup prépare un secret. Rien n'est actif tant qu'un premier code n'a pas été vérifié.
func (s *Server) totpSetup(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct{ Confirm string }
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	me, _ := s.session(r)
	if s.mustChange(r) {
		return nil, httpError{403, "changez d'abord le mot de passe de départ"}
	}
	if s.store.View().totp(me.account) != nil {
		return nil, bad("la double authentification est déjà active")
	}
	host := s.cfg.Hostnames[0]
	if me.enroll { // le mot de passe vient d'être saisi : il n'est pas redemandé
		host = me.login + "@" + host
	} else if err := s.confirm(r, in.Confirm); err != nil {
		return nil, err
	}
	raw := randBytes(20)
	secret := b32.EncodeToString(raw)
	uri := "otpauth://totp/" + url.PathEscape("Certmanager:"+host) + "?secret=" + secret + "&issuer=Certmanager"
	code, err := qr.Encode(uri, qr.M)
	if err != nil {
		return nil, err
	}
	c, _ := r.Cookie(s.cookieName())
	s.auth.mu.Lock()
	x, ok := s.auth.sessions[hashToken(c.Value)]
	if ok {
		x.setup, x.setupExp = raw, time.Now().Add(setupTTL)
		s.auth.sessions[hashToken(c.Value)] = x
	}
	s.auth.mu.Unlock()
	if !ok {
		return nil, httpError{401, "connectez-vous"}
	}
	return map[string]any{"secret": secret, "uri": uri, "size": code.Size, "path": qrPath(code)}, nil
}

// qrPath dessine le QR code en tracé SVG : une bande par suite de modules noirs.
func qrPath(c *qr.Code) string {
	var b strings.Builder
	for y := range c.Size {
		for x := 0; x < c.Size; x++ {
			w := 0
			for x+w < c.Size && c.Black(x+w, y) {
				w++
			}
			if w > 0 {
				fmt.Fprintf(&b, "M%d %dh%dv1h-%dz", x, y, w, w)
				x += w
			}
		}
	}
	return b.String()
}

func (s *Server) totpEnable(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct{ Code string }
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	x, _ := s.session(r)
	if x.setup == nil || time.Now().After(x.setupExp) {
		return nil, bad("cette activation a expiré : recommencez")
	}
	step := totpMatch(x.setup, cleanCode(in.Code), time.Now(), 0)
	if step == 0 {
		return nil, bad("code incorrect : vérifiez que l'heure du téléphone et celle du serveur sont justes")
	}
	codes, hashes := newRecovery()
	t := &TOTPSettings{SecretEnc: s.store.Seal(string(x.setup), totpKey(x.account)), LastStep: step, Recovery: hashes}
	if err := s.store.Update(func(d *DB) error {
		if d.totp(x.account) != nil {
			return bad("la double authentification est déjà active")
		}
		if x.local() {
			d.TOTP = t
		} else {
			d.Accounts[x.account] = &Account{Name: x.login, TOTP: t, LastSeen: time.Now().UTC(), LastRole: x.role.key()}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	// Une session ouverte sans code ne doit pas survivre à l'activation.
	s.keepOnly(r, false)
	s.eventBy(r, "warn", "Double authentification activée pour %s depuis %s", s.who(r), clientIP(r))
	return map[string]any{"codes": codes}, nil
}

// keepOnly ferme les autres sessions du compte connecté et dit si la sienne doit encore activer la
// double authentification.
func (s *Server) keepOnly(r *http.Request, enroll bool) {
	c, _ := r.Cookie(s.cookieName())
	keep := hashToken(c.Value)
	s.auth.mu.Lock()
	defer s.auth.mu.Unlock()
	me, ok := s.auth.sessions[keep]
	if !ok {
		return
	}
	for k, x := range s.auth.sessions {
		if k != keep && x.account == me.account {
			delete(s.auth.sessions, k)
		}
	}
	if me.enroll != enroll {
		me.exp = time.Now().Add(map[bool]time.Duration{true: setupTTL, false: sessionTTL}[enroll])
	}
	me.setup, me.enroll = nil, enroll
	s.auth.sessions[keep] = me
}

// confirmTOTP exige le mot de passe et un code avant de toucher à la double authentification.
func (s *Server) confirmTOTP(r *http.Request) error {
	var in struct{ Confirm, Code string }
	if err := readJSON(r, &in); err != nil {
		return err
	}
	me, _ := s.session(r)
	if s.store.View().totp(me.account) == nil {
		return bad("la double authentification n'est pas active")
	}
	if err := s.confirm(r, in.Confirm); err != nil {
		return err
	}
	return s.verifyCode(r, me.account, in.Code)
}

func (s *Server) totpRecovery(_ http.ResponseWriter, r *http.Request) (any, error) {
	if err := s.confirmTOTP(r); err != nil {
		return nil, err
	}
	me, _ := s.session(r)
	codes, hashes := newRecovery()
	if err := s.store.Update(func(d *DB) error {
		t := d.totp(me.account)
		if t == nil {
			return errNotFound
		}
		t.Recovery = hashes
		return nil
	}); err != nil {
		return nil, err
	}
	s.eventBy(r, "warn", "Nouveaux codes de secours créés pour %s depuis %s", s.who(r), clientIP(r))
	return map[string]any{"codes": codes}, nil
}

// totpDisable retire la double authentification du compte connecté. Un compte de l'annuaire doit aussitôt
// en activer une nouvelle : c'est ainsi qu'il change de téléphone.
func (s *Server) totpDisable(_ http.ResponseWriter, r *http.Request) (any, error) {
	if err := s.confirmTOTP(r); err != nil {
		return nil, err
	}
	me, _ := s.session(r)
	if err := s.store.Update(func(d *DB) error {
		if me.local() {
			d.TOTP = nil
		} else {
			delete(d.Accounts, me.account)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	// La double authentification est obligatoire : après l'avoir retirée, la session doit en activer
	// une nouvelle tout de suite (c'est ainsi qu'on change de téléphone), pour l'annuaire comme pour le compte local.
	s.keepOnly(r, true)
	s.eventBy(r, "warn", "Double authentification désactivée pour %s depuis %s", s.who(r), clientIP(r))
	return nil, nil
}

// ResetTOTP désactive la double authentification depuis la ligne de commande, serveur arrêté.
func (s *Server) ResetTOTP() error {
	if !s.TOTPActive() {
		return errors.New("la double authentification n'est pas active")
	}
	if err := s.store.Update(func(d *DB) error { d.TOTP = nil; return nil }); err != nil {
		return err
	}
	s.event("warn", "Double authentification désactivée depuis la ligne de commande du serveur")
	return nil
}

// accountName nomme un compte dans le journal avant l'ouverture de sa session.
func (s *Server) accountName(account string) string {
	if account == "" {
		return localAdmin
	}
	if a := s.store.View().Accounts[account]; a != nil {
		return a.Name
	}
	return account
}

func (s *Server) TOTPActive() bool { return s.store.View().TOTP != nil }
