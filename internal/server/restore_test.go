package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"certmanager/internal/proto"
)

func dockerBackup(t *testing.T, config string, compose *proto.ComposeCopy) ([]byte, string) {
	t.Helper()
	s, _, dir, key := newBackup(t)
	s.cfg.path = filepath.Join(t.TempDir(), "server.json")
	os.WriteFile(s.cfg.path, []byte(config), 0o600)
	if compose != nil {
		b, _ := json.Marshal(compose)
		os.WriteFile(filepath.Join(s.cfg.DataDir, proto.ComposeFile), b, 0o600)
	}
	if st := s.runBackupJob(t); st.Error != "" {
		t.Fatal(st.Error)
	}
	b, err := os.ReadFile(filepath.Join(dir, backupsIn(t, dir)[0]))
	if err != nil {
		t.Fatal(err)
	}
	return b, key
}

func restoreInto(t *testing.T, raw []byte, key string, trial bool) (string, func(string) string) {
	t.Helper()
	base := filepath.Join(t.TempDir(), "image.yaml")
	os.WriteFile(base, []byte("de l'image"), 0o600)
	dir := filepath.Join(t.TempDir(), "certmanager")
	if err := RestoreDocker(io.Discard, bytes.NewReader(raw), key, DockerRestore{Dir: dir, Compose: base, Trial: trial}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "data", dbFile)); err != nil {
		t.Error(err)
	}
	return dir, func(name string) string { b, _ := os.ReadFile(filepath.Join(dir, name)); return string(b) }
}

// Une sauvegarde d'avant la 1.24 ne contient pas compose.yaml : celui de l'image est repris, avec les variables d'origine.
func TestRestoreDockerOld(t *testing.T) {
	t.Setenv("CERTMANAGER_HOSTNAMES", "certs.exemple.fr,10.0.0.1")
	t.Setenv("CERTMANAGER_SMTP_PASSWORD", `a'b$c d`)
	raw, key := dockerBackup(t, `{"listen":":8443","data_dir":"/data"}`, nil)
	_, read := restoreInto(t, raw, key, false)
	if read("compose.yaml") != "de l'image" || read("config/server.json") != "" {
		t.Error("compose.yaml ou server.json inattendu")
	}
	env := read(".env")
	for _, want := range []string{"CERTMANAGER_HOSTNAMES=certs.exemple.fr,10.0.0.1\n", `CERTMANAGER_SMTP_PASSWORD='a\'b$c d'` + "\n", "COMPOSE_FILE=compose.yaml:compose.restauration.yaml\n"} {
		if !strings.Contains(env, want) {
			t.Errorf("%q absent de %q", want, env)
		}
	}
	y := read(composeRestore)
	if !strings.Contains(y, "CERTMANAGER_SMTP_PASSWORD: ${CERTMANAGER_SMTP_PASSWORD}") || !strings.Contains(y, "- ./data:/data") || strings.Contains(y, "HOSTNAMES") {
		t.Error(y)
	}
}

func TestRestoreDockerCompose(t *testing.T) {
	raw, key := dockerBackup(t, `{"data_dir":"/data","hostnames":["x"]}`, &proto.ComposeCopy{Service: "certs", Files: []proto.ComposeEntry{
		{Path: "/srv/c/compose.yaml", Content: []byte("le mien")},
		{Path: "/srv/c/compose.restauration.yaml", Content: []byte("ancienne restauration")},
		{Path: "/srv/c/.env", Env: true, Content: []byte("A=1\nCOMPOSE_FILE=compose.yaml:compose.restauration.yaml\nB=2")},
	}})
	_, read := restoreInto(t, raw, key, false)
	if read("compose.yaml") != "le mien" || read(".env") != "A=1\nB=2\nCOMPOSE_FILE=compose.yaml:compose.restauration.yaml\n" {
		t.Errorf("%q %q", read("compose.yaml"), read(".env"))
	}
	if y := read(composeRestore); !strings.Contains(y, `"certs":`) || !strings.Contains(y, "./config/server.json") || strings.Contains(y, "ancienne") {
		t.Error(y)
	}
}

// Un serveur installé sans Docker (1.24 et avant) se restaure dans Docker.
func TestRestoreNative(t *testing.T) {
	conf := `{"hostnames":["certs.exemple.fr"],"listen":":9443","http01_listen":":80","data_dir":"/var/lib/certmanager"}`
	raw, key := dockerBackup(t, conf, nil)
	_, read := restoreInto(t, raw, key, false)
	y := read("compose.yaml")
	if !strings.Contains(y, `"9443:9443"`) || !strings.Contains(y, `"80:80"`) || !strings.Contains(y, "https://127.0.0.1:9443/") || !strings.Contains(read("server.json"), `"data_dir": "/data"`) {
		t.Error(y, read("server.json"))
	}
	if !strings.Contains(y, "create_host_path: true") { // le dossier de sauvegarde de ce test
		t.Error("dossier de sauvegarde oublié", y)
	}
	if !strings.Contains(read(".env"), "CERTMANAGER_HOSTNAMES=certs.exemple.fr\n") {
		t.Error(read(".env"))
	}
	if _, read = restoreInto(t, raw, key, true); !strings.Contains(read("config/server.json"), `"listen":":8443"`) {
		t.Error(read("config/server.json"))
	}

	// Ce qui dépend de la machine n'est pas deviné : rien n'est écrit.
	raw, key = dockerBackup(t, `{"data_dir":"/var/lib/certmanager","tls_cert":"/etc/ssl/a.crt"}`, nil)
	dir := filepath.Join(t.TempDir(), "x")
	if err := RestoreDocker(io.Discard, bytes.NewReader(raw), key, DockerRestore{Dir: dir}); err == nil || !strings.Contains(err.Error(), "tls_cert") {
		t.Error(err)
	}
	if list, _ := os.ReadDir(dir); len(list) != 0 {
		t.Error("fichiers laissés en place", list)
	}
}

func TestComposeCopy(t *testing.T) {
	s, _ := newTest(t)
	put := func(v any) *proto.ComposeCopy {
		b, _ := json.Marshal(v)
		os.WriteFile(filepath.Join(s.cfg.DataDir, proto.ComposeFile), b, 0o600)
		return s.composeCopy()
	}
	e := func(p string, env bool) proto.ComposeEntry { return proto.ComposeEntry{Path: p, Env: env} }
	if put(proto.ComposeCopy{Service: "c", Files: []proto.ComposeEntry{e("/a/compose.yaml", false), e("/a/.env", true)}}) == nil {
		t.Error("copie correcte refusée")
	}
	for _, x := range [][]proto.ComposeEntry{nil, {e("/a/..", false)}, {e("", false)}, {e("/a/c.yaml", false), e("/b/c.yaml", false)}, {e("/a/prod.env", true)}} {
		if put(proto.ComposeCopy{Service: "c", Files: x}) != nil {
			t.Errorf("%+v accepté", x)
		}
	}
	if x := put(proto.ComposeCopy{Service: "c", Shared: true}); x == nil || !x.Shared {
		t.Error("projet partagé non signalé")
	}
}

func TestTrial(t *testing.T) {
	raw, key := dockerBackup(t, `{"data_dir":"/data","hostnames":["certs.exemple.fr"]}`, nil)
	dir, read := restoreInto(t, raw, key, true)
	var y struct {
		Services map[string]struct {
			Networks    []string
			Ports       []string
			Environment map[string]string
			Volumes     []any
		}
		Networks map[string]struct{ Internal bool }
	}
	if err := json.Unmarshal([]byte(read("compose.yaml")), &y); err != nil {
		t.Fatal(err)
	}
	c, front := y.Services["certmanager"], y.Services["acces"]
	if !y.Networks["isole"].Internal || !slices.Equal(c.Networks, []string{"isole"}) || len(c.Ports) != 0 || c.Environment[trialEnv] != "true" || len(front.Volumes) != 0 {
		t.Errorf("essai mal isolé : %+v", y)
	}

	t.Setenv(trialEnv, "true")
	os.WriteFile(filepath.Join(dir, "server.json"), []byte(`{"data_dir":"data","hostnames":["certs.exemple.fr"]}`), 0o600)
	cfg, err := LoadConfig(filepath.Join(dir, "server.json"))
	if err != nil || !cfg.Trial || cfg.CheckUpdates {
		t.Fatal(err, cfg)
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cl := &testClient{t: t, h: s.routes()}
	if code, out := cl.call("POST", "/api/login", map[string]any{"password": testPw}); code != 200 {
		t.Fatal(out)
	}
	s.passEnroll()
	if cl.cookie.Name == "__Host-cm" {
		t.Error("l'essai fermerait la session du vrai serveur")
	}
	code, out := cl.call("GET", "/api/state", nil)
	if code != 200 || out["trial"] != true || len(out["certs"].([]any)) != 1 {
		t.Error(code, out["trial"])
	}
	for _, a := range s.api() {
		m, p, _ := strings.Cut(a.pattern, " ")
		if a.min == roleNone || strings.HasSuffix(p, "/export") {
			continue
		}
		if code, out := cl.call(m, strings.ReplaceAll(p, "{id}", "x"), map[string]any{}); code != 403 || out["error"] != errTrial.msg {
			t.Errorf("%s permis pendant un essai : %d %v", a.pattern, code, out)
		}
	}
	id := out["certs"].([]any)[0].(map[string]any)["id"].(string)
	if _, out := cl.call("POST", "/api/certs/"+id+"/export", map[string]any{}); out["error"] == errTrial.msg {
		t.Error("export refusé")
	}
	for _, p := range []string{syncPath, "/agent/v1/enroll", mcpPath} {
		if code, _ := cl.call("POST", p, map[string]any{}); code != 404 && code != 405 {
			t.Errorf("%s répond %d pendant un essai", p, code)
		}
	}
	s.queue(alert{topic: aboutSystem, msg: "x"})
	if len(s.notifyCh) != 0 {
		t.Error("alerte partie pendant un essai")
	}
}

type answers []string

func (a *answers) Ask(string, bool) (string, error) {
	if len(*a) == 0 {
		return "", ErrNoTerminal
	}
	x := (*a)[0]
	*a = (*a)[1:]
	return x, nil
}

func TestFetch(t *testing.T) {
	dir := t.TempDir()
	put := func(n string) { os.WriteFile(filepath.Join(dir, n), []byte(n), 0o600) }
	old, last := "certmanager-certs.exemple.fr-20261201T010000Z.tar.gz.age", "certmanager-certs.exemple.fr-20261224T010000Z.tar.gz.age"
	fetch := func(from string, a ...string) string {
		t.Helper()
		to := filepath.Join(t.TempDir(), "x")
		q := answers(a)
		if err := FetchBackup(context.Background(), io.Discard, &q, from, to); err != nil {
			return "erreur : " + err.Error()
		}
		b, _ := os.ReadFile(to)
		return string(b)
	}
	put("autre.txt")
	if s := fetch(dir); !strings.Contains(s, "aucune sauvegarde") {
		t.Error(s)
	}
	put(old)
	put(last)
	for want, a := range map[string][]string{last: {""}, old: {"9", "x", "2"}} {
		if got := fetch(dir, a...); got != want {
			t.Errorf("%v : %s", a, got)
		}
	}
	if got := fetch(dir); got != last { // sans terminal : la plus récente
		t.Error(got)
	}
	if got := fetch(filepath.Join(dir, old)); got != old {
		t.Error(got)
	}
	put("certmanager-autre-20261225T010000Z.tar.gz.age") // deux serveurs : pas de choix au hasard
	if got := fetch(dir); !strings.Contains(got, "terminal") {
		t.Error(got)
	}
}

func TestParseSource(t *testing.T) {
	for in, want := range map[string][5]string{
		`\\nas\p\a\b`:               {"smb", "nas", "p", `a\b`, ""},
		`\\nas\p\a\c.tar.gz.age`:    {"smb", "nas", "p", "a", "c.tar.gz.age"},
		`//nas/p/c.tar.gz.age`:      {"smb", "nas", "p", "", "c.tar.gz.age"},
		`sftp://moi@nas:2222/a/b`:   {"sftp", "nas", "", "/a/b", ""},
		`SFTP://nas/a/c.tar.gz.age`: {"sftp", "nas", "", "/a", "c.tar.gz.age"},
		`sftp://nas`:                {},
		`\\nas`:                     {},
	} {
		c, name, err := parseSource(in)
		if !RemoteBackup(in) {
			t.Error(in)
		}
		if want[0] == "" {
			if err == nil {
				t.Errorf("%s accepté", in)
			}
			continue
		}
		if err != nil || [5]string{c.Kind, c.Host, c.Share, c.Dir, name} != want {
			t.Errorf("%s : %+v %s %v", in, c, name, err)
		}
	}
	if RemoteBackup("/root/x.age") || RemoteBackup("x.age") {
		t.Error("chemin local pris pour une autre machine")
	}
}

// Une adresse sftp:// : empreinte confirmée, mauvais mot de passe redemandé.
func TestFetchSFTP(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "certmanager-c-20261224T010000Z.tar.gz.age"), []byte("ok"), 0o600)
	port := fakeSFTP(t, "127.0.0.1:0", testSigner(t), "bon", "")
	from := "sftp://sauvegarde@127.0.0.1:" + strconv.Itoa(port) + dir
	to := filepath.Join(t.TempDir(), "x")
	q := answers{"n"}
	if err := FetchBackup(context.Background(), io.Discard, &q, from, to); err == nil {
		t.Error("empreinte refusée ignorée")
	}
	q = answers{"o", "faux", "bon"}
	if err := FetchBackup(context.Background(), io.Discard, &q, from, to); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(to); string(b) != "ok" {
		t.Error(string(b))
	}
}
