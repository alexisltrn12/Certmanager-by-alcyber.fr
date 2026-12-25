package server

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func readAPI(t *testing.T, c *testClient, key, path, ip string) (int, map[string]any) {
	t.Helper()
	r := httptest.NewRequest("GET", path, nil)
	r.RemoteAddr = ip + ":1234"
	r.Header.Set("Authorization", "Bearer "+key)
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, r)
	out := map[string]any{}
	json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func version(from, days int) Version {
	now := time.Now()
	return Version{ID: newID(), NotBefore: now.AddDate(0, 0, -from), NotAfter: now.AddDate(0, 0, days).Add(time.Hour), KeyEnc: "SECRET-CHIFFRE", Fingerprint: "f"}
}

func fillDB(t *testing.T, s *Server) {
	t.Helper()
	now := time.Now().UTC()
	err := s.store.Update(func(d *DB) error {
		d.Certificates["a"] = &Certificate{ID: "a", Name: "site-secret", Domains: []string{"www.secret.fr"}, Source: "import", Versions: []Version{version(80, 10)}}
		d.Certificates["b"] = &Certificate{ID: "b", Name: "court", Source: "issuer", AutoRenew: true, Versions: []Version{version(1, 5)}, PendingKey: "SECRET-CHIFFRE"}
		d.Agents["n"] = &Agent{ID: "n", Name: "SRV-SECRET", OS: "linux", LastSeen: now, SecretHash: "SECRET-CHIFFRE"}
		d.Deployments["d"] = &Deployment{ID: "d", CertID: "a", AgentID: "n", Kind: "nginx", Status: "ok"}
		d.BackupQuiet = true
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestReadAPIAccess(t *testing.T) {
	s, c := newTest(t)
	fillDB(t, s)
	status, read, ai := newKey(t, c, "Zabbix", "status", testPw), newKey(t, c, "Appli", "read", testPw), newKey(t, c, "IA", "admin", testPw)

	details := []string{"certificates", "certificates/a", "certificates/site-secret", "servers", "installations", "discovered-certificates", "events"}
	for _, p := range append([]string{"status"}, details...) {
		path := readPath + "/" + p
		wantStatus := 403
		if p == "status" {
			wantStatus = 200
		}
		for _, x := range []struct {
			name, key string
			want      int
		}{{"état", status, wantStatus}, {"lecture", read, 200}, {"IA", ai, 403}, {"sans clé", "", 401}, {"fausse clé", read + "x", 401}} {
			code, out := readAPI(t, c, x.key, path, "192.0.2.1")
			if code != x.want {
				t.Errorf("%s, %s : %d %v", p, x.name, code, out)
			}
			if strings.Contains(fmt.Sprint(out), "SECRET-CHIFFRE") {
				t.Errorf("%s donne un secret : %v", p, out)
			}
		}
		// Ni la session du navigateur, ni une écriture.
		if code, _ := c.call("GET", path, nil); code != 401 {
			t.Errorf("%s avec un cookie : %d", p, code)
		}
		if code, _ := c.call("POST", path, nil); code != 405 {
			t.Errorf("POST %s : %d", p, code)
		}
	}
	if _, out := readAPI(t, c, status, readPath+"/status", "192.0.2.1"); strings.Contains(strings.ToLower(fmt.Sprint(out)), "secret") {
		t.Errorf("l'état donne un nom : %v", out)
	}
	srv := httptest.NewServer(c.h)
	defer srv.Close()
	for _, k := range []string{status, read} {
		if code, _ := post(t, srv.URL, k, "", "", oldInit); code != 403 {
			t.Errorf("clé d'application acceptée par l'accès des IA : %d", code)
		}
		for _, p := range []string{"/api/state", "/agent/v1/check"} {
			if code, _ := readAPI(t, c, k, p, "192.0.2.1"); code != 401 {
				t.Errorf("%s avec une clé d'application : %d", p, code)
			}
		}
	}
	// Le port des machines extérieures ne montre pas l'API.
	if code, _ := readAPI(t, &testClient{t: t, h: s.outsideRoutes()}, read, readPath+"/status", "192.0.2.1"); code != 404 {
		t.Errorf("API sur le port des machines extérieures : %d", code)
	}

	for role, days := range map[string]int{"status": maxStatusDays, "read": maxKeyDays} {
		for _, d := range []int{0, days + 1} {
			if code, _ := c.call("POST", "/api/keys", map[string]any{"name": "x", "role": role, "days": d, "confirm": testPw}); code != 400 {
				t.Errorf("clé %s de %d jours acceptée", role, d)
			}
		}
	}
	if code, out := c.call("POST", "/api/keys", map[string]any{"name": "longue", "role": "status", "days": maxStatusDays, "confirm": testPw}); code != 200 {
		t.Error(out)
	}
}

func TestReadAPIAnswers(t *testing.T) {
	s, c := newTest(t)
	fillDB(t, s)
	key := newKey(t, c, "Appli", "read", testPw)
	get := func(path string, want int) map[string]any {
		t.Helper()
		code, out := readAPI(t, c, key, readPath+path, "192.0.2.1")
		if code != want {
			t.Errorf("%s : %d %v", path, code, out)
		}
		return out
	}
	list := func(path, name string) int { t.Helper(); return len(get(path, 200)[name].([]any)) }
	for path, want := range map[string]int{"/certificates": 2, "/certificates?expires_within_days=7": 1, "/certificates?search=SECRET.fr": 1, "/certificates?search=rien": 0} {
		if n := list(path, "certificates"); n != want {
			t.Errorf("%s : %d", path, n)
		}
	}
	if n := list("/installations?status=failed", "installations"); n != 0 {
		t.Error(n)
	}
	if n := list("/events?limit=1", "events"); n != 1 {
		t.Error(n)
	}
	if out := get("/certificates/Site-Secret", 200); len(out["installations"].([]any)) != 1 {
		t.Error(out)
	}
	get("/certificates/inconnu", 404)
	for _, p := range []string{"/status?days=x", "/status?days=-1", "/certificates?expires_within_days=x", "/installations?status=fail", "/events?limit=201", "/events?level=x", "/discovered-certificates?include_managed=1"} {
		get(p, 400)
	}

	// Deux machines qui interrogent en alternance ne remplissent pas le journal.
	before := len(s.store.View().Events)
	for i := range 10 {
		readAPI(t, c, key, readPath+"/status", fmt.Sprintf("192.0.2.%d", 10+i%2))
	}
	if n := len(s.store.View().Events) - before; n != 2 {
		t.Errorf("%d événements pour deux adresses", n)
	}
}

func TestStatus(t *testing.T) {
	now := time.Now().UTC()
	db := func(fn func(*DB)) *DB {
		d := &DB{Certificates: map[string]*Certificate{}, Agents: map[string]*Agent{}, Deployments: map[string]*Deployment{}, BackupQuiet: true}
		fn(d)
		return d
	}
	cert := func(source string, from, days int, lastError string) func(*DB) {
		return func(d *DB) {
			d.Certificates["a"] = &Certificate{Source: source, AutoRenew: source == "issuer", LastError: lastError, Versions: []Version{version(from, days)}}
		}
	}
	backup := func(st *BackupState) func(*DB) {
		return func(d *DB) { d.Backup, d.BackupState = &BackupSettings{Hour: 2}, st }
	}
	for _, x := range []struct {
		name string
		db   *DB
		want []string
		code int
	}{
		{"vide", db(func(*DB) {}), nil, 0},
		{"importé, encore long", db(cert("import", 10, 80, "")), nil, 0},
		{"importé, 20 jours", db(cert("import", 70, 20, "")), []string{"certificates_expiring"}, 1},
		{"importé, 3 jours", db(cert("import", 80, 3, "")), []string{"certificates_expiring_urgent", "certificates_expiring"}, 2},
		{"importé, expiré", db(cert("import", 90, -2, "")), []string{"certificates_expired"}, 2},
		{"court et renouvelé tout seul", db(cert("issuer", 1, 5, "")), nil, 0},
		{"renouvellement en échec", db(cert("issuer", 65, 25, "refus")), []string{"certificates_expiring", "certificates_failed"}, 1},
		{"renouvellement oublié", db(cert("issuer", 70, 20, "")), []string{"certificates_expiring"}, 1},
		{"jamais obtenu", db(func(d *DB) { d.Certificates["a"] = &Certificate{Source: "issuer", LastError: "refus"} }), []string{"certificates_failed"}, 1},
		{"révoqué", db(func(d *DB) {
			cert("import", 80, 3, "")(d)
			d.Certificates["a"].Versions[0].RevokedAt = now
		}), nil, 0},
		{"installation en échec", db(func(d *DB) { d.Deployments["d"] = &Deployment{Status: "failed"} }), []string{"installations_failed"}, 1},
		{"serveur absent", db(func(d *DB) { d.Agents["a"] = &Agent{LastSeen: now.Add(-time.Hour)} }), []string{"servers_offline"}, 1},
		{"sauvegarde non réglée", db(func(d *DB) { d.BackupQuiet = false }), []string{"backup_disabled"}, 1},
		{"première sauvegarde à venir", db(backup(nil)), nil, 0},
		{"sauvegarde faite", db(backup(&BackupState{LastOK: now.Add(-20 * time.Hour)})), nil, 0},
		{"sauvegarde en retard", db(backup(&BackupState{LastOK: now.Add(-30 * time.Hour)})), []string{"backup_late"}, 1},
		{"sauvegarde en échec", db(backup(&BackupState{LastOK: now.Add(-20 * time.Hour), Failures: 1})), []string{"backup_failed"}, 1},
	} {
		out := statusOf(x.db, now, statusSoon)
		if !slices.Equal(out.Problems, x.want) || out.StatusCode != x.code || out.Status != []string{"ok", "warning", "critical"}[x.code] {
			t.Errorf("%s : %s %d %v", x.name, out.Status, out.StatusCode, out.Problems)
		}
	}
	if out := statusOf(db(cert("import", 70, 20, "")), now, 14); out.StatusCode != 0 || out.Certificates.Within != 14 {
		t.Errorf("délai choisi ignoré : %+v", out)
	}
}

// Une clé d'état ne dépend pas de l'annuaire ; une clé de lecture suit son propriétaire.
func TestReadAPIDirectoryOwner(t *testing.T) {
	s, local := newTest(t)
	ad := newFakeAD(t)
	ad.set("alice", func(u *fakeUser) { u.group = gAdmin })
	if code, out := local.call("POST", "/api/ldap", ad.settings(nil)); code != 200 {
		t.Fatal(out)
	}
	c := &testClient{t: t, h: local.h}
	enroll(t, c, "alice")
	status, read := newKey(t, c, "Zabbix", "status", "secret"), newKey(t, c, "Appli", "read", "secret")
	ad.set("alice", func(u *fakeUser) { u.disabled = true })
	s.recheckAccounts()
	if code, _ := readAPI(t, local, status, readPath+"/status", "192.0.2.1"); code != 200 {
		t.Errorf("clé d'état : %d", code)
	}
	if code, _ := readAPI(t, local, read, readPath+"/status", "192.0.2.1"); code != 401 {
		t.Errorf("clé de lecture : %d", code)
	}
}

// Une clé sans expiration se demande explicitement, et reste valable jusqu'à sa suppression.
func TestKeyForever(t *testing.T) {
	s, c := newTest(t)
	srv := httptest.NewServer(c.h)
	defer srv.Close()
	for _, role := range []string{"status", "read", "admin"} {
		for _, in := range []map[string]any{{}, {"days": 30, "forever": true}, {"days": 0, "forever": false}} {
			in["name"], in["role"], in["confirm"] = "x", role, testPw
			if code, _ := c.call("POST", "/api/keys", in); code != 400 {
				t.Errorf("clé acceptée avec %v", in)
			}
		}
		code, out := c.call("POST", "/api/keys", map[string]any{"name": role, "role": role, "forever": true, "confirm": testPw})
		if code != 200 {
			t.Fatal(out)
		}
		key := out["key"].(string)
		use := func() int {
			if role == "admin" {
				code, _ := post(t, srv.URL, key, "", "", oldInit)
				return code
			}
			code, out := readAPI(t, c, key, readPath+"/status", "192.0.2.1")
			if k, _ := out["key"].(map[string]any); code == 200 && (k == nil || k["expires_at"] != nil || k["days_left"] != nil) {
				t.Errorf("durée annoncée pour une clé sans expiration : %v", out["key"])
			}
			return code
		}
		if code := use(); code != 200 {
			t.Errorf("%s : %d", role, code)
		}
		keys := s.store.View().APIKeys
		c.call("DELETE", "/api/keys/"+keys[len(keys)-1].ID, nil)
		if code := use(); code != 401 {
			t.Errorf("%s, clé supprimée : %d", role, code)
		}
	}
}
