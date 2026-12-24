package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"certmanager/internal/proto"
)

func TestCheckTarget(t *testing.T) {
	linux := &Agent{OS: "linux", Target: &proto.Target{Services: map[string]string{"nginx": "nginx introuvable sur ce serveur", "apache": "configuration refusée"},
		Allowed: []string{"/etc/nginx/ssl", "/etc/ssl"}, Dirs: []string{"/etc/ssl", "/etc/ssl/sites"}, Packages: "apt"}}
	win := &Agent{OS: "windows", Target: &proto.Target{Services: map[string]string{"iis": "IIS introuvable sur ce serveur"}, Allowed: []string{`C:\Certs`}, Dirs: []string{`C:\Certs`}}}
	more := &Agent{OS: "linux", Target: &proto.Target{Allowed: []string{"/etc/ssl"}, More: true}}
	files := func(dir string) map[string]string {
		return map[string]string{"cert_path": dir + "a.crt", "key_path": dir + "a.key"}
	}
	for _, x := range []struct {
		a      *Agent
		kind   string
		params map[string]string
		want   []string // « texte|commande »
	}{
		{&Agent{OS: "linux"}, "nginx", files("/nulle/part/"), nil}, // agent d'avant la 1.19
		{linux, "haproxy", files("/etc/ssl/"), nil},
		{linux, "haproxy", files("/etc/ssl/../ssl/sites/"), nil},
		{linux, "nginx", files("/etc/ssl/sites/"), []string{"nginx introuvable sur ce serveur|sudo apt update && sudo apt install -y nginx"}},
		{linux, "apache", files("/etc/ssl/sites/"), []string{"configuration refusée|"}},
		{linux, "nginx", map[string]string{"cert_path": "/etc/ssl/a.crt", "hook": "/bin/x"}, nil},
		{linux, "haproxy", files("/etc/nginx/ssl/"), []string{"le dossier de /etc/nginx/ssl/a.crt n'existe pas|sudo mkdir -p /etc/nginx/ssl"}},
		{linux, "haproxy", files("/etc/ssl/l'été/"), []string{`le dossier de /etc/ssl/l'été/a.crt n'existe pas|sudo mkdir -p '/etc/ssl/l'\''été'`}},
		{linux, "haproxy", files("/etc/ssl2/"), []string{"/etc/ssl2/a.crt est hors des dossiers autorisés (allowed_paths dans agent.json)|"}},
		{linux, "haproxy", files("/etc/ssl/../../root/"), []string{"/etc/ssl/../../root/a.crt est hors des dossiers autorisés (allowed_paths dans agent.json)|"}},
		{more, "haproxy", files("/etc/ssl/x/"), nil},
		{win, "files", files(`c:\certs\`), nil},
		{win, "files", files(`C:/Certs/Web/`), []string{`le dossier de C:/Certs/Web/a.crt n'existe pas|New-Item -ItemType Directory -Force -Path 'C:/Certs/Web'`}},
		{win, "iis", nil, []string{"IIS introuvable sur ce serveur|Install-WindowsFeature Web-Server -IncludeManagementTools"}},
	} {
		var got []string
		for _, p := range checkTarget(x.a, x.kind, x.params) {
			got = append(got, p.Text+"|"+p.Command)
		}
		if !slices.Equal(got, x.want) {
			t.Errorf("%s %v : %q", x.kind, x.params, got)
		}
	}
	if c := installCommand(&Agent{OS: "linux", Target: &proto.Target{Packages: "dnf"}}, "apache"); !strings.Contains(c, "httpd") {
		t.Error(c)
	}
}

// L'agent annonce ce qui manque, l'interface le montre, et l'administrateur peut passer outre.
func TestDeployCheck(t *testing.T) {
	s, c := newTest(t)
	addTestCert(t, c, "www.exemple.fr")
	id := ""
	for id = range s.store.View().Certificates {
	}
	s.store.Update(func(d *DB) error {
		d.Agents["n"] = &Agent{ID: "n", Name: "web", OS: "linux", SecretHash: hashToken("s")}
		return nil
	})
	dirs := []string{"/etc/ssl"}
	for i := range proto.MaxDirs + 5 {
		dirs = append(dirs, fmt.Sprint("/etc/ssl/", i))
	}
	b, _ := json.Marshal(proto.SyncRequest{Version: "1.19.0", Target: &proto.Target{Services: map[string]string{"nginx": "nginx introuvable sur ce serveur", "autre": "x"},
		Allowed: []string{"/etc/ssl"}, Dirs: dirs}})
	r := httptest.NewRequest("POST", "/agent/v1/sync", bytes.NewReader(b))
	r.Header.Set("Authorization", "Bearer n.s")
	w := httptest.NewRecorder()
	if c.h.ServeHTTP(w, r); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if x := s.store.View().Agents["n"].Target; len(x.Dirs) != proto.MaxDirs || !x.More || len(x.Services) != 1 {
		t.Errorf("%+v", x)
	}
	in := map[string]any{"certId": id, "agentId": "n", "kind": "nginx", "params": map[string]string{"cert_path": "/etc/ssl/a.crt", "key_path": "/etc/ssl/a.key"}}
	if code, out := c.call("POST", "/api/deployments", in); code != 200 || len(out["problems"].([]any)) != 1 || len(s.store.View().Deployments) != 0 {
		t.Fatal(code, out)
	}
	in["force"] = true
	if code, out := c.call("POST", "/api/deployments", in); code != 200 || len(s.store.View().Deployments) != 1 {
		t.Fatal(code, out)
	}
}

func TestParseShare(t *testing.T) {
	for in, want := range map[string]string{
		`\\nas\sauvegardes\certmanager\srv`: `nas 445 sauvegardes certmanager\srv`,
		`//192.0.2.1/s`:                     `192.0.2.1 445 s `,
		`smb://nas.exemple.fr:1445/s/a b/`:  `nas.exemple.fr 1445 s a b`,
		`SMB://nas/s`:                       `nas 445 s `,
		`\\nas`:                             "",
		`nas\s`:                             "",
		`\\nas\s\..\x`:                      "",
		`\\nas\s\a:b`:                       "",
		`\\nas:99999\s`:                     "",
		`\\user@nas\s`:                      "",
		`/mnt/nas`:                          "",
		"":                                  "",
	} {
		host, port, share, dir, err := parseShare(in)
		if got := fmt.Sprint(host, " ", port, " ", share, " ", dir); err == nil && got != want || (err != nil) != (want == "") {
			t.Errorf("%q : %q %v", in, got, err)
		}
	}
	c := &BackupSettings{Kind: "smb", Host: "nas", Port: 445, Share: "s"}
	if w := c.where(); w != `\\nas\s` {
		t.Error(w)
	}
	if c.Dir = `a\b`; c.where() != `\\nas\s\a\b` {
		t.Error(c.where())
	}
}
