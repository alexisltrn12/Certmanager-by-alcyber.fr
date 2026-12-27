package server

import (
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// as donne à la session du client le rôle d'un compte de l'annuaire.
func as(s *Server, account, login string, r role) {
	s.auth.mu.Lock()
	defer s.auth.mu.Unlock()
	for k, x := range s.auth.sessions {
		x.account, x.login, x.role = account, login, r
		s.auth.sessions[k] = x
	}
}

// Ce que chaque rôle peut faire, écrit une seconde fois : un droit élargi par erreur fait échouer ce test.
func TestRoles(t *testing.T) {
	all := []string{"POST /api/logout", "POST /api/password", "GET /api/state", "POST /api/totp/setup", "POST /api/totp/enable", "POST /api/activity"}
	reader := []string{"POST /api/totp/recovery", "POST /api/totp/disable"}
	operator := []string{"POST /api/certs/import", "POST /api/certs/issue", "POST /api/certs/csr", "POST /api/certs/{id}/complete",
		"POST /api/certs/{id}/renew", "POST /api/certs/{id}/settings", "POST /api/deployments", "POST /api/deployments/{id}/redeploy",
		"DELETE /api/deployments/{id}", "POST /api/discovery/run"}
	want := map[string]role{}
	for r, list := range map[role][]string{roleNone: all, roleReader: reader, roleOperator: operator} {
		for _, p := range list {
			want[p] = r
		}
	}
	s, c := newTest(t)
	admin := 0
	for _, a := range s.api() {
		min, listed := want[a.pattern]
		if !listed {
			min = roleAdmin
			admin++
		}
		delete(want, a.pattern)
		if a.min != min {
			t.Errorf("%s : rôle %s au lieu de %s", a.pattern, a.min, min)
		}
		method, path, _ := strings.Cut(strings.ReplaceAll(a.pattern, "{id}", "x"), " ")
		if code, _ := (&testClient{t: t, h: c.h}).call(method, path, map[string]any{}); code != 401 {
			t.Errorf("%s sans session : %d", a.pattern, code)
		}
		if a.min == roleNone {
			continue
		}
		for r := roleNone; r < a.min; r++ {
			as(s, "id", "alice", r)
			if code, out := c.call(method, path, map[string]any{}); code != 403 || out["error"] != errRole.msg {
				t.Errorf("%s avec le rôle %s : %d %v", a.pattern, r, code, out)
			}
		}
	}
	if len(want) > 0 || admin < 15 {
		t.Errorf("actions disparues : %v", want)
	}
	as(s, "id", "alice", roleOperator)
	if code, _ := c.call("POST", "/api/password", map[string]any{"current": testPw, "next": "un nouveau mot de passe"}); code != 403 {
		t.Error("un opérateur change le mot de passe administrateur local")
	}
	for _, p := range []string{"owner", "group"} {
		code, _ := c.call("POST", "/api/deployments", map[string]any{"kind": "files", "params": map[string]any{"combined_path": "/etc/ssl/a.pem", p: "alice"}})
		if code != 403 {
			t.Errorf("un opérateur choisit %s : %d", p, code)
		}
	}
	for _, r := range []role{roleReader, roleOperator} {
		as(s, "id", "alice", r)
		code, out := c.call("GET", "/api/state", nil)
		if code != 200 || out["role"] != r.key() {
			t.Error(code, out["role"])
		}
		for _, k := range []string{"mail", "mailTexts", "notify", "ldap", "accounts", "trash", "alerts", "webhook", "alertDays", "pfxDefault", "update"} {
			if _, ok := out[k]; ok {
				t.Errorf("réglage %s envoyé au rôle %s", k, r)
			}
		}
	}
}

type fakeUser struct {
	guid, name, pass, group string
	disabled                bool
}

// fakeAD répond comme un contrôleur de domaine aux seules demandes de Certmanager.
type fakeAD struct {
	mu    sync.Mutex
	users map[string]*fakeUser // par nom
	down  bool
	port  int
}

const (
	gAdmin  = "CN=Certs-Admins,DC=exemple,DC=fr"
	gOper   = "CN=Certs-Operateurs,DC=exemple,DC=fr"
	gReader = "CN=Certs-Lecture,DC=exemple,DC=fr"
)

func newFakeAD(t *testing.T) *fakeAD {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	f := &fakeAD{port: l.Addr().(*net.TCPAddr).Port, users: map[string]*fakeUser{}}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f
}

func (f *fakeAD) set(name string, change func(*fakeUser)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.users[name] == nil {
		f.users[name] = &fakeUser{guid: "guid-" + name, name: name, pass: "secret"}
	}
	change(f.users[name])
}

func userDN(u *fakeUser) string { return "CN=" + u.name + ",DC=exemple,DC=fr" }

func (f *fakeAD) serve(c net.Conn) {
	defer c.Close()
	for {
		p, err := ber.ReadPacket(c)
		if err != nil || len(p.Children) < 2 {
			return
		}
		f.mu.Lock()
		down := f.down
		f.mu.Unlock()
		if down {
			return
		}
		id, op := p.Children[0].Value.(int64), p.Children[1]
		send := func(body *ber.Packet) {
			m := ber.NewSequence("")
			m.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
			m.AppendChild(body)
			c.Write(m.Bytes())
		}
		result := func(tag ber.Tag, code int) {
			r := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
			r.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, ""))
			for range 2 {
				r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
			}
			send(r)
		}
		switch op.Tag {
		case ldap.ApplicationBindRequest:
			code := ldap.LDAPResultInvalidCredentials
			dn, pw := op.Children[1].Data.String(), op.Children[2].Data.String()
			f.mu.Lock()
			for _, u := range f.users {
				if dn == userDN(u) && pw == u.pass && !u.disabled {
					code = ldap.LDAPResultSuccess
				}
			}
			f.mu.Unlock()
			if dn == "lecture" && pw == "lecture" {
				code = ldap.LDAPResultSuccess
			}
			result(ldap.ApplicationBindResponse, code)
		case ldap.ApplicationSearchRequest:
			base := op.Children[0].Data.String()
			filter, _ := ldap.DecompileFilter(op.Children[6])
			var found [][2]string // DN et nom
			attrs := map[string]string{}
			f.mu.Lock()
			for _, u := range f.users {
				if strings.Contains(filter, "(sAMAccountName="+u.name+")") {
					found = append(found, [2]string{userDN(u)})
					attrs = map[string]string{"sAMAccountName": u.name, "objectGUID": u.guid, "userAccountControl": "512"}
					if u.disabled {
						attrs["userAccountControl"] = "514"
					}
				}
				if base == userDN(u) && u.group != "" && strings.Contains(filter, adInChain) && strings.Contains(filter, u.group) {
					found = append(found, [2]string{base})
				}
			}
			f.mu.Unlock()
			for _, g := range []string{gAdmin, gOper, gReader} {
				if strings.Contains(filter, "(cn="+strings.TrimPrefix(strings.Split(g, ",")[0], "CN=")+")") {
					found = append(found, [2]string{g})
				}
			}
			for _, e := range found {
				r := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "")
				r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, e[0], ""))
				list := ber.NewSequence("")
				for k, v := range attrs {
					a, vals := ber.NewSequence(""), ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
					a.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, k, ""))
					vals.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, v, ""))
					a.AppendChild(vals)
					list.AppendChild(a)
				}
				r.AppendChild(list)
				send(r)
			}
			result(ldap.ApplicationSearchResultDone, ldap.LDAPResultSuccess)
		default:
			return
		}
	}
}

func (f *fakeAD) settings(extra map[string]any) map[string]any {
	m := map[string]any{"kind": "ad", "host": "127.0.0.1", "port": f.port, "security": "none", "baseDn": "DC=exemple,DC=fr",
		"bindUser": "lecture", "bindPassword": "lecture", "group": "Certs-Admins", "confirm": testPw}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

// enroll passe la première connexion d'un compte de l'annuaire et renvoie son secret et ses codes de secours.
func enroll(t *testing.T, c *testClient, login string) ([]byte, []any) {
	t.Helper()
	if code, out := c.call("POST", "/api/login", map[string]any{"login": login, "password": "secret"}); code != 200 || out["totp"] != nil {
		t.Fatal(code, out)
	}
	if _, out := c.call("GET", "/api/state", nil); out["mustEnroll"] != true || len(out) != 2 {
		t.Fatalf("état donné avant la double authentification : %v", out)
	}
	return enableTOTP(t, c)
}

func TestDirectoryAccounts(t *testing.T) {
	s, local := newTest(t)
	ad := newFakeAD(t)
	ad.set("alice", func(u *fakeUser) { u.group = gAdmin })
	ad.set("oscar", func(u *fakeUser) { u.group = gOper })
	ad.set("lea", func(u *fakeUser) { u.group = gReader })
	ad.set("zoe", func(u *fakeUser) {})
	client := func() *testClient { return &testClient{t: t, h: local.h} }
	login := func(c *testClient, name, code string) (int, map[string]any) {
		c.cookie = nil
		return c.call("POST", "/api/login", map[string]any{"login": name, "password": "secret", "code": code})
	}

	if code, _ := local.call("POST", "/api/ldap", ad.settings(map[string]any{"operatorGroup": "Certs-Admins"})); code != 400 {
		t.Error("le même groupe sert à deux rôles")
	}
	// Réglage d'avant la 1.14 : un seul groupe, dont les membres gardent tous les droits.
	if code, out := local.call("POST", "/api/ldap", ad.settings(nil)); code != 200 {
		t.Fatal(out)
	}
	if code, _ := login(client(), "oscar", ""); code != 403 {
		t.Error("groupe non choisi, mais accepté")
	}
	if code, out := local.call("POST", "/api/ldap", ad.settings(map[string]any{"operatorGroup": "Certs-Operateurs", "readerGroup": "Certs-Lecture"})); code != 200 {
		t.Fatal(out)
	}
	if code, _ := login(client(), "zoe", ""); code != 403 {
		t.Error("compte sans groupe accepté")
	}

	alice, oscar, lea := client(), client(), client()
	// Avant d'activer la double authentification, le mot de passe seul ne donne accès à rien.
	login(alice, "alice", "")
	for _, a := range s.api() {
		if method, path, _ := strings.Cut(strings.ReplaceAll(a.pattern, "{id}", "x"), " "); a.min > roleNone || strings.HasSuffix(path, "password") {
			if code, _ := alice.call(method, path, map[string]any{"confirm": "secret"}); code != 403 {
				t.Errorf("%s permis sans double authentification : %d", a.pattern, code)
			}
		}
	}
	stolen := client()
	login(stolen, "alice", "")
	rawA, codesA := enroll(t, alice, "alice")
	if code, _ := stolen.call("GET", "/api/state", nil); code != 401 {
		t.Error("une session ouverte avec le mot de passe seul survit à l'activation")
	}
	rawO, codesO := enroll(t, oscar, "oscar")
	enroll(t, lea, "lea")
	if strings.Contains(string(s.store.raw), b32.EncodeToString(rawA)) {
		t.Error("secret en clair dans la base")
	}
	for c, want := range map[*testClient]string{alice: "admin", oscar: "operator", lea: "reader"} {
		if _, out := c.call("GET", "/api/state", nil); out["role"] != want {
			t.Errorf("rôle %v au lieu de %s", out["role"], want)
		}
	}
	if s.TOTPActive() {
		t.Error("un compte de l'annuaire a changé la double authentification du compte local")
	}

	// Connexions suivantes : le code du bon compte est exigé.
	step := time.Now().Unix() / totpPeriod
	c := client()
	if code, out := login(c, "oscar", ""); code != 200 || out["totp"] != true || c.cookie != nil {
		t.Error("code non demandé", code, out)
	}
	if code, _ := login(c, "oscar", totpCode(rawA, step)); code != 403 {
		t.Error("le code d'un autre compte est accepté")
	}
	if code, _ := login(c, "oscar", codesA[0].(string)); code != 403 {
		t.Error("le code de secours d'un autre compte est accepté")
	}
	if code, out := login(c, `EXEMPLE\oscar`, totpCode(rawO, step)); code != 200 || c.cookie == nil {
		t.Error(code, out)
	}
	if code, _ := login(client(), "oscar", totpCode(rawO, step)); code != 403 {
		t.Error("un code sert deux fois")
	}

	// Changement de groupe : appliqué aux sessions ouvertes, et tout de suite pour une action sensible.
	ad.set("alice", func(u *fakeUser) { u.group = gOper })
	if code, out := alice.call("POST", "/api/pfx-password", map[string]any{"password": "fichier-123", "confirm": "secret"}); code != 403 || out["error"] != errRole.msg {
		t.Error("droit retiré mais encore utilisable", code, out)
	}
	if _, out := alice.call("GET", "/api/state", nil); out["role"] != "operator" {
		t.Error("session non mise à jour", out["role"])
	}
	ad.set("alice", func(u *fakeUser) { u.group = gAdmin })
	ad.set("oscar", func(u *fakeUser) { u.group = "" })
	ad.set("lea", func(u *fakeUser) { u.disabled = true })
	ad.mu.Lock()
	ad.down = true
	ad.mu.Unlock()
	s.recheckAccounts()
	if code, _ := oscar.call("GET", "/api/state", nil); code != 200 {
		t.Error("une panne de l'annuaire ferme les sessions")
	}
	ad.mu.Lock()
	ad.down = false
	ad.mu.Unlock()
	s.recheckAccounts()
	if _, out := alice.call("GET", "/api/state", nil); out["role"] != "admin" {
		t.Error("rôle rendu mais non repris", out["role"])
	}
	for n, c := range map[string]*testClient{"oscar": oscar, "lea": lea} {
		if code, _ := c.call("GET", "/api/state", nil); code != 401 {
			t.Errorf("%s garde sa session sans droit : %d", n, code)
		}
	}

	// Téléphone perdu : un administrateur réinitialise, et l'ancien secret ne sert plus.
	ad.set("oscar", func(u *fakeUser) { u.group = gOper })
	id := ""
	for k, a := range s.store.View().Accounts {
		if a.Name == "oscar" {
			id = k
		}
	}
	if code, _ := alice.call("DELETE", "/api/accounts/"+id, map[string]any{"confirm": "faux"}); code != 403 {
		t.Error("réinitialisation sans mot de passe")
	}
	if code, out := alice.call("DELETE", "/api/accounts/"+id, map[string]any{"confirm": "secret"}); code != 200 {
		t.Error(out)
	}
	if code, _ := login(oscar, "oscar", codesO[0].(string)); code != 200 {
		t.Error("connexion refusée après la réinitialisation")
	}
	if _, out := oscar.call("GET", "/api/state", nil); out["mustEnroll"] != true {
		t.Error("double authentification non redemandée")
	}

	// Un autre compte créé plus tard sous le même nom n'hérite de rien.
	ad.set("alice", func(u *fakeUser) { u.guid = "autre" })
	if code, out := login(client(), "alice", ""); code != 200 || out["totp"] != nil {
		t.Error("double authentification d'un ancien compte réutilisée", out)
	}
	s.recheckAccounts()
	if code, _ := alice.call("GET", "/api/state", nil); code != 401 {
		t.Error("la session de l'ancien compte reste ouverte")
	}

	// Changer de téléphone : le compte doit aussitôt en activer un autre.
	ad.set("alice", func(u *fakeUser) { u.guid = "guid-alice" })
	if code, out := login(alice, "alice", codesA[1].(string)); code != 200 {
		t.Fatal(out)
	}
	if code, out := alice.call("POST", "/api/totp/disable", map[string]any{"confirm": "secret", "code": codesA[2]}); code != 200 {
		t.Fatal(out)
	}
	if _, out := alice.call("GET", "/api/state", nil); out["mustEnroll"] != true {
		t.Error("un compte de l'annuaire se passe de double authentification")
	}

	// Le compte local sert de secours, annuaire coupé ou non.
	if code, _ := local.call("DELETE", "/api/ldap", nil); code != 200 {
		t.Error("le compte local ne peut pas retirer l'annuaire")
	}
	if code, _ := alice.call("GET", "/api/state", nil); code != 401 {
		t.Error("session gardée après le retrait de l'annuaire")
	}
}
