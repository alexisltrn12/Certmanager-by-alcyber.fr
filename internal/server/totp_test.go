package server

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTOTPCode(t *testing.T) {
	// Valeurs de l'annexe B de la RFC 6238, réduites à 6 chiffres.
	key := []byte("12345678901234567890")
	for at, want := range map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130"} {
		if got := totpCode(key, at/totpPeriod); got != want {
			t.Errorf("%d : %s au lieu de %s", at, got, want)
		}
	}
	now := time.Unix(1111111109, 0)
	st := now.Unix() / totpPeriod
	if totpMatch(key, totpCode(key, st-1), now, 0) != st-1 || totpMatch(key, totpCode(key, st+1), now, 0) != st+1 {
		t.Error("un décalage de 30 secondes doit être toléré")
	}
	if totpMatch(key, totpCode(key, st-2), now, 0) != 0 || totpMatch(key, totpCode(key, st), now, st) != 0 || totpMatch(key, "", now, 0) != 0 {
		t.Error("code ancien, déjà utilisé ou vide accepté")
	}
}

// enableTOTP active la double authentification et renvoie le secret et les codes de secours.
func enableTOTP(t *testing.T, c *testClient) ([]byte, []any) {
	t.Helper()
	code, out := c.call("POST", "/api/totp/setup", map[string]any{"confirm": testPw})
	if code != 200 {
		t.Fatal(out)
	}
	raw, err := b32.DecodeString(out["secret"].(string))
	if err != nil {
		t.Fatal(err)
	}
	// Période précédente : il reste deux codes utilisables pour la suite du test.
	code, out = c.call("POST", "/api/totp/enable", map[string]any{"code": totpCode(raw, time.Now().Unix()/totpPeriod-1)})
	if code != 200 {
		t.Fatal(out)
	}
	return raw, out["codes"].([]any)
}

func TestTOTPLogin(t *testing.T) {
	s, c := newTest(t)
	other := &testClient{t: t, h: c.h}
	other.call("POST", "/api/login", map[string]any{"password": testPw})

	if code, _ := c.call("POST", "/api/totp/setup", map[string]any{"confirm": "faux"}); code != 403 {
		t.Error("activation sans le bon mot de passe")
	}
	c.call("POST", "/api/totp/setup", map[string]any{"confirm": testPw})
	if code, _ := c.call("POST", "/api/totp/enable", map[string]any{"code": "abc"}); code != 400 || s.TOTPActive() {
		t.Error("activation sans code valable")
	}
	raw, codes := enableTOTP(t, c)
	if len(codes) != recoveryCount {
		t.Fatal(codes)
	}
	if code, _ := other.call("GET", "/api/state", nil); code != 401 {
		t.Error("une session ouverte sans code survit à l'activation")
	}
	if code, out := c.call("GET", "/api/state", nil); code != 200 || out["totp"].(map[string]any)["recovery"] != 10.0 {
		t.Error("la session qui active doit rester ouverte", out["totp"])
	}
	if strings.Contains(string(s.store.raw), b32.EncodeToString(raw)) || strings.Contains(string(s.store.raw), codes[0].(string)) {
		t.Error("secret en clair dans la base")
	}

	n := &testClient{t: t, h: c.h}
	try := func(pw, k string) (int, map[string]any) {
		return n.call("POST", "/api/login", map[string]any{"password": pw, "code": k})
	}
	if code, out := try(testPw, ""); code != 200 || out["totp"] != true || n.cookie != nil {
		t.Error("le mot de passe seul ne doit pas ouvrir de session", code, out)
	}
	now := totpCode(raw, time.Now().Unix()/totpPeriod)
	if code, out := try("faux", now); code != 403 || out["error"] != "identifiant ou mot de passe incorrect" {
		t.Error(code, out)
	}
	if code, out := try(testPw, now); code != 200 || n.cookie == nil {
		t.Fatal(code, out)
	}
	n.cookie = nil
	if code, _ := try(testPw, now); code != 403 || n.cookie != nil {
		t.Error("un code sert deux fois")
	}
	// Un code de secours marche une fois, quelle que soit la façon de l'écrire.
	k := strings.ToLower(strings.ReplaceAll(codes[3].(string), "-", " "))
	if code, out := try(testPw, k); code != 200 {
		t.Error(out)
	}
	if code, _ := try(testPw, k); code != 403 {
		t.Error("un code de secours sert deux fois")
	}

	// Nouveaux codes de secours, puis désactivation.
	if code, _ := c.call("POST", "/api/totp/recovery", map[string]any{"confirm": testPw}); code != 403 {
		t.Error("codes de secours recréés sans code")
	}
	code, out := c.call("POST", "/api/totp/recovery", map[string]any{"confirm": testPw, "code": codes[0]})
	if code != 200 {
		t.Fatal(out)
	}
	if code, _ := try(testPw, codes[1].(string)); code != 403 {
		t.Error("un ancien code de secours marche encore")
	}
	fresh := out["codes"].([]any)
	if code, _ := c.call("POST", "/api/totp/disable", map[string]any{"confirm": "faux", "code": fresh[0]}); code != 403 || !s.TOTPActive() {
		t.Error("désactivation sans mot de passe")
	}
	if code, out := c.call("POST", "/api/totp/disable", map[string]any{"confirm": testPw, "code": fresh[0]}); code != 200 || s.TOTPActive() {
		t.Error(out)
	}
	n.cookie = nil
	if code, _ := try(testPw, ""); code != 200 || n.cookie == nil {
		t.Error("connexion simple impossible après désactivation")
	}
}

func TestTOTPLimit(t *testing.T) {
	s, c := newTest(t)
	_, codes := enableTOTP(t, c)
	for i := range maxFailures + 1 {
		// Chaque essai vient d'une autre adresse : la limite porte sur le compte.
		r := httptest.NewRequest("POST", "/api/login", strings.NewReader(`{"password":"`+testPw+`","code":"000"}`))
		r.Header.Set("X-Certmanager", "1")
		r.RemoteAddr = "192.0.2." + string(rune('1'+i)) + ":1000"
		w := httptest.NewRecorder()
		c.h.ServeHTTP(w, r)
		if want := map[bool]int{true: 403, false: 429}[i < maxFailures]; w.Code != want {
			t.Errorf("essai %d : %d au lieu de %d", i+1, w.Code, want)
		}
	}
	if code, _ := c.call("POST", "/api/login", map[string]any{"password": testPw, "code": codes[0]}); code != 429 {
		t.Error("la limite ne tient pas")
	}
	if err := s.ResetTOTP(); err != nil {
		t.Fatal(err)
	}
	if code, _ := c.call("POST", "/api/login", map[string]any{"password": testPw}); code != 200 {
		t.Error("connexion impossible après reset-totp")
	}
	if s.ResetTOTP() == nil {
		t.Error("reset-totp doit dire qu'il n'y a rien à désactiver")
	}
}

func TestTOTPLocalOnly(t *testing.T) {
	s, c := newTest(t)
	s.auth.mu.Lock()
	for k, x := range s.auth.sessions {
		x.login = "alice"
		s.auth.sessions[k] = x
	}
	s.auth.mu.Unlock()
	if code, _ := c.call("POST", "/api/totp/setup", map[string]any{"confirm": testPw}); code != 403 {
		t.Error("un compte de l'annuaire ne doit pas pouvoir verrouiller le compte local")
	}
}
