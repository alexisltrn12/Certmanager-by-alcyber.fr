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

// TOTPSettings protège le compte administrateur local, si l'utilisateur l'a activée.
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
	// Les essais de code sont comptés pour le compte entier : changer d'adresse IP ne donne pas d'essais en plus.
	totpLimiter = "totp"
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

// verifyCode accepte un code de l'application ou un code de secours, et le consomme.
func (s *Server) verifyCode(r *http.Request, code string) error {
	t := s.store.View().TOTP
	if t == nil {
		return nil
	}
	if !s.auth.allowed(totpLimiter) {
		return httpError{429, "trop de codes refusés : réessayez dans 15 minutes"}
	}
	raw, err := s.store.Unseal(t.SecretEnc, totpLabel)
	if err != nil {
		return err
	}
	code = cleanCode(code)
	left := -1
	err = s.store.Update(func(d *DB) error {
		if d.TOTP == nil {
			return errTOTPCode
		}
		if st := totpMatch([]byte(raw), code, time.Now(), d.TOTP.LastStep); st > 0 {
			d.TOTP.LastStep = st
			return nil
		}
		i := slices.Index(d.TOTP.Recovery, hashToken(code))
		if i < 0 {
			return errTOTPCode
		}
		d.TOTP.Recovery = slices.Delete(d.TOTP.Recovery, i, i+1)
		left = len(d.TOTP.Recovery)
		return nil
	})
	if errors.Is(err, errTOTPCode) {
		s.event("warn", "Code de double authentification refusé depuis %s", clientIP(r))
	}
	if err != nil {
		return err
	}
	s.auth.forgive(totpLimiter)
	if left >= 0 {
		s.event("warn", "Code de secours utilisé depuis %s, il en reste %d", clientIP(r), left)
	}
	return nil
}

// localOnly réserve une action au compte administrateur local : c'est le seul que ce réglage protège.
func (s *Server) localOnly(r *http.Request) error {
	if x, ok := s.session(r); !ok || x.login != "" {
		return httpError{403, "connectez-vous avec le compte administrateur local pour changer ce réglage"}
	}
	return nil
}

func (s *Server) totpView(db *DB) map[string]any {
	if db.TOTP == nil {
		return nil
	}
	return map[string]any{"recovery": len(db.TOTP.Recovery)}
}

// totpSetup prépare un secret. Rien n'est actif tant qu'un premier code n'a pas été vérifié.
func (s *Server) totpSetup(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct{ Confirm string }
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	if err := s.localOnly(r); err != nil {
		return nil, err
	}
	if s.store.View().TOTP != nil {
		return nil, bad("la double authentification est déjà active")
	}
	if err := s.verifyPassword(r, in.Confirm); err != nil {
		return nil, err
	}
	raw := randBytes(20)
	secret := b32.EncodeToString(raw)
	uri := "otpauth://totp/" + url.PathEscape("Certmanager:"+s.cfg.Hostnames[0]) + "?secret=" + secret + "&issuer=Certmanager"
	code, err := qr.Encode(uri, qr.M)
	if err != nil {
		return nil, err
	}
	c, _ := r.Cookie(cookieName)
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
	if err := s.localOnly(r); err != nil {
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
	t := &TOTPSettings{SecretEnc: s.store.Seal(string(x.setup), totpLabel), LastStep: step, Recovery: hashes}
	if err := s.store.Update(func(d *DB) error {
		if d.TOTP != nil {
			return bad("la double authentification est déjà active")
		}
		d.TOTP = t
		return nil
	}); err != nil {
		return nil, err
	}
	// Une session ouverte sans code ne doit pas survivre à l'activation.
	s.dropOtherLocalSessions(r)
	s.event("warn", "Double authentification activée depuis %s", clientIP(r))
	return map[string]any{"codes": codes}, nil
}

func (s *Server) dropOtherLocalSessions(r *http.Request) {
	c, _ := r.Cookie(cookieName)
	keep := hashToken(c.Value)
	s.auth.mu.Lock()
	defer s.auth.mu.Unlock()
	for k, x := range s.auth.sessions {
		if k == keep {
			x.setup = nil
			s.auth.sessions[k] = x
		} else if x.login == "" {
			delete(s.auth.sessions, k)
		}
	}
}

// confirmTOTP exige le mot de passe et un code avant de toucher à la double authentification.
func (s *Server) confirmTOTP(r *http.Request) error {
	var in struct{ Confirm, Code string }
	if err := readJSON(r, &in); err != nil {
		return err
	}
	if err := s.localOnly(r); err != nil {
		return err
	}
	if s.store.View().TOTP == nil {
		return bad("la double authentification n'est pas active")
	}
	if err := s.verifyPassword(r, in.Confirm); err != nil {
		return err
	}
	return s.verifyCode(r, in.Code)
}

func (s *Server) totpRecovery(_ http.ResponseWriter, r *http.Request) (any, error) {
	if err := s.confirmTOTP(r); err != nil {
		return nil, err
	}
	codes, hashes := newRecovery()
	if err := s.store.Update(func(d *DB) error {
		if d.TOTP == nil {
			return errNotFound
		}
		d.TOTP.Recovery = hashes
		return nil
	}); err != nil {
		return nil, err
	}
	s.event("warn", "Nouveaux codes de secours créés depuis %s", clientIP(r))
	return map[string]any{"codes": codes}, nil
}

func (s *Server) totpDisable(_ http.ResponseWriter, r *http.Request) (any, error) {
	if err := s.confirmTOTP(r); err != nil {
		return nil, err
	}
	if err := s.store.Update(func(d *DB) error { d.TOTP = nil; return nil }); err != nil {
		return nil, err
	}
	s.event("warn", "Double authentification désactivée depuis %s", clientIP(r))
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

func (s *Server) TOTPActive() bool { return s.store.View().TOTP != nil }
