package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func write(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, text := range files {
		p := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(strings.ReplaceAll(text, "ROOT", dir)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

const immich = `# Immich
server {
    listen 80;
    server_name immich.exemple.fr;
    return 301 https://$host$request_uri;
}
server {
    listen 443 ssl; # managed by Certbot
    listen [::]:443 ssl;
    http2 on;
    server_name immich.exemple.fr www.immich.exemple.fr;
    ssl_certificate "/etc/letsencrypt/live/immich.exemple.fr/fullchain.pem"; # managed by Certbot
    ssl_certificate_key /etc/letsencrypt/live/immich.exemple.fr/privkey.pem; # managed by Certbot
    location ~* \.(js|css)$ { expires 1d; add_header X "a;b}"; }
    if ($host = "${server_name}") { return 200 'l\'ok {'; }
}
`

func TestNginxConf(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, map[string]string{
		"nginx.conf": "events {}\nhttp {\n include mime.types;\n ssl_certificate /c/defaut.crt; ssl_certificate_key /c/defaut.key;\n include sites-enabled/*;\n" +
			" server { listen 8443 ssl; server_name herite.fr; }\n server { listen 9443 ssl; server_name ~^x$; include ssl.conf; }\n" +
			" server { listen 7443 ssl; ssl_certificate /c/rsa.crt; ssl_certificate_key /c/rsa.key; ssl_certificate /c/ec.crt; ssl_certificate_key /c/ec.key; }\n" +
			" server { listen 6443 ssl; ssl_certificate /c/$ssl_server_name.crt; ssl_certificate_key /c/k.key; }\n}\n",
		"mime.types":              "types { text/html html htm; }",
		"ssl.conf":                "ssl_certificate certs/snippet.crt;\nssl_certificate_key certs/snippet.key;",
		"sites-available/immich":  immich,
		"sites-available/inutile": "server { listen 443 ssl; ssl_certificate /non; }",
	})
	os.Mkdir(filepath.Join(dir, "sites-enabled"), 0o755)
	os.Symlink("../sites-available/immich", filepath.Join(dir, "sites-enabled/immich"))
	w, err := readNginx(nil, filepath.Join(dir, "nginx.conf"))
	if err != nil {
		t.Fatal(err)
	}
	gs := map[string]*group{}
	for _, g := range w.groups() {
		gs[g.cert] = g
	}
	g := gs["/etc/letsencrypt/live/immich.exemple.fr/fullchain.pem"]
	if g == nil || g.problem != nil || !slices.Equal(g.names, []string{"immich.exemple.fr", "www.immich.exemple.fr"}) || !slices.Equal(g.listen, []string{"127.0.0.1:443", "[::1]:443"}) {
		t.Fatalf("%+v", g)
	}
	files, after := change(g.edits, map[string]string{g.cert: "/n/a.crt", g.key: "/n/a.key"})
	want := strings.NewReplacer(`"/etc/letsencrypt/live/immich.exemple.fr/fullchain.pem"`, "/n/a.crt", "/etc/letsencrypt/live/immich.exemple.fr/privkey.pem", "/n/a.key").Replace(immich)
	if len(files) != 1 || files[0].real != filepath.Join(dir, "sites-available/immich") || string(after[files[0]]) != want {
		t.Errorf("%s", after[files[0]])
	}
	if g := gs["/c/defaut.crt"]; g == nil || g.problem != nil || !slices.Equal(g.names, []string{"herite.fr"}) {
		t.Errorf("réglage hérité : %+v", g)
	}
	if g := gs[filepath.Join(dir, "certs/snippet.crt")]; g == nil || g.problem != nil || !g.odd {
		t.Errorf("fichier inclus : %+v", g)
	}
	for _, p := range []string{"/c/rsa.crt", "/c/ec.crt", "/c/$ssl_server_name.crt"} {
		if gs[p] == nil || gs[p].problem == nil {
			t.Errorf("%s aurait dû être refusé", p)
		}
	}
	if gs["/non"] != nil {
		t.Error("un site non activé ne doit pas apparaître")
	}
}

func TestNginxUnusual(t *testing.T) {
	for _, text := range []string{"http { server { }", "http { } }", "http { content_by_lua_block { x = '}' } }", `a "b"c;`, "a b", "include absent.conf;"} {
		dir := t.TempDir()
		write(t, dir, map[string]string{"nginx.conf": text})
		if _, err := readNginx(nil, filepath.Join(dir, "nginx.conf")); err == nil {
			t.Errorf("%q aurait dû être refusé", text)
		}
	}
	dir := t.TempDir()
	write(t, dir, map[string]string{"nginx.conf": "include nginx.conf;"})
	if _, err := readNginx(nil, filepath.Join(dir, "nginx.conf")); err == nil {
		t.Error("inclusion sans fin")
	}
	write(t, dir, map[string]string{"nginx.conf": "# Ansible managed\nhttp { server { listen 443 ssl; ssl_certificate /a.crt; ssl_certificate_key /a.key; } }"})
	w, err := readNginx(nil, filepath.Join(dir, "nginx.conf"))
	if err != nil || w.groups()[0].problem == nil {
		t.Error("un fichier écrit par un autre outil doit être refusé")
	}
}

func TestApacheConf(t *testing.T) {
	dir := t.TempDir()
	site := "<IfModule mod_ssl.c>\n<VirtualHost *:443 [::]:443>\n\tServerName https://www.exemple.fr:443\n\tServerAlias exemple.fr \\\n\t\t*.exemple.fr\n" +
		"\tSSLEngine on\n\tSSLCertificateFile \"/etc/ssl/a.crt\"\n  sslcertificatekeyfile /etc/ssl/a.key\n\tSSLCertificateChainFile /etc/ssl/a.chain\n" +
		"\t<Directory \"/var/www\">\n\t\tRequire all granted\n\t</Directory>\n</VirtualHost>\n</IfModule>\n"
	write(t, dir, map[string]string{
		"apache2.conf": "# SSLCertificateFile /non\nIncludeOptional sites/*.conf\nInclude ports.conf\n<IfModule !mod_ssl.c>\n<VirtualHost *:443>\nSSLCertificateFile /non\n</VirtualHost>\nInclude absent.conf\n</IfModule>\n" +
			"<VirtualHost *:8443>\nSSLEngine on\nServerName combi.fr\nSSLCertificateFile /c/combi.pem\n</VirtualHost>\n",
		"ports.conf":   "Listen 443\n",
		"sites/a.conf": site,
	})
	w, err := readApache(nil, dir, filepath.Join(dir, "apache2.conf"), map[string]bool{"ssl_module": true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	gs := w.groups()
	if len(gs) != 2 {
		t.Fatalf("%d groupes", len(gs))
	}
	g := gs[0]
	if g.problem != nil || g.chain != "/etc/ssl/a.chain" || !slices.Equal(g.names, []string{"www.exemple.fr", "exemple.fr", "*.exemple.fr"}) || !slices.Equal(g.listen, []string{"127.0.0.1:443", "[::1]:443"}) {
		t.Errorf("%+v", g)
	}
	files, after := change(g.edits, map[string]string{g.cert: "/n/a.crt", g.key: "/n/a.key", g.chain: "/n/a.chain"})
	want := strings.NewReplacer(`"/etc/ssl/a.crt"`, "/n/a.crt", "/etc/ssl/a.key", "/n/a.key", "/etc/ssl/a.chain", "/n/a.chain").Replace(site)
	if len(files) != 1 || string(after[files[0]]) != want {
		t.Errorf("%s", after[files[0]])
	}
	if gs[1].problem == nil {
		t.Error("clé et certificat dans le même fichier : à refuser")
	}
	for _, text := range []string{"<VirtualHost *:443>\n", "<Macro X $a>\n</Macro>\n", "<IfVersion >= 2.4>\n<VirtualHost *:443>\n</VirtualHost>\n</IfVersion>\n", "Include ${X}/a.conf\n", "</VirtualHost>\n"} {
		write(t, dir, map[string]string{"x.conf": text})
		if _, err := readApache(nil, dir, filepath.Join(dir, "x.conf"), nil, map[string]bool{"X": true}); err == nil {
			t.Errorf("%q aurait dû être refusé", text)
		}
	}
}

func TestTarget(t *testing.T) {
	for in, want := range map[string]string{"443": "127.0.0.1:443", "*:443": "127.0.0.1:443", "[::]:443": "[::1]:443", "10.0.0.1:8443": "10.0.0.1:8443", "10.0.0.1": "10.0.0.1:80",
		"[2001:db8::1]:443": "[2001:db8::1]:443", "localhost:443": "localhost:443", "unix:/run/x.sock": "", "*:*": ""} {
		if got := target(in, "80"); got != want {
			t.Errorf("%s : %s", in, got)
		}
	}
}
