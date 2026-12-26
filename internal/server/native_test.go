package server

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPlanNative(t *testing.T) {
	// Le fichier d'exemple fourni jusqu'à la 1.24 : le port 80 oblige à publier les ports.
	p, err := planNative([]byte(`{"listen":"10.0.0.5:9443","web_listen":":443","http01_listen":":80","hostnames":["certs.exemple.fr","10.0.0.5"],
		"data_dir":"/var/lib/certmanager","alerts":{"smtp_port":587},"issuers":[
		{"name":"CA","type":"local_ca","ca_cert":"/var/lib/certmanager/moi/ca.crt","ca_key":"/var/lib/certmanager/moi/ca.key"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if p.host || strings.Join(p.ports, " ") != "10.0.0.5:9443:9443 443:443 80:80" || p.health != "https://127.0.0.1:9443/" || p.dataDir != "/var/lib/certmanager" {
		t.Errorf("%+v", p)
	}
	for _, want := range []string{`"listen": ":9443"`, `"data_dir": "/data"`, `"ca_key": "/data/moi/ca.key"`, `"smtp_port": 587`} {
		if !strings.Contains(string(p.conf), want) {
			t.Errorf("%s absent de %s", want, p.conf)
		}
	}
	path := filepath.Join(t.TempDir(), "server.json") // le serveur doit pouvoir le relire
	os.WriteFile(path, p.conf, 0o600)
	if _, err := LoadConfig(path); err != nil {
		t.Error(err)
	}

	// Sans petit port, le réseau de la machine garde tout à l'identique, proxy local compris.
	p, err = planNative([]byte(`{"hostnames":["x"],"listen":"127.0.0.1:8443","trusted_proxies":["127.0.0.1"],"data_dir":"donnees"}`))
	if err != nil || !p.host || p.health != "" || p.dataDir != "/etc/certmanager/donnees" || !strings.Contains(string(p.conf), `"127.0.0.1:8443"`) {
		t.Errorf("%+v %v", p, err)
	}

	for conf, want := range map[string]string{
		`{"tls_cert":"/etc/ssl/a.crt","tls_key":"/etc/ssl/a.key"}`:                           "tls_cert",
		`{"issuers":[{"type":"acme","dns_hook":["/x"]},{"type":"command","command":["y"]}]}`: "dns_hook, command",
		`{"data_dir":"/d","issuers":[{"type":"local_ca","ca_key":"/ailleurs/ca.key"}]}`:      "ca_key",
		`{"http01_listen":":80","trusted_proxies":["127.0.0.0/8"]}`:                          "trusted_proxies",
		`{"listen":"8443"}`: "illisible",
	} {
		if _, err := planNative([]byte(conf)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s : %v", conf, err)
		}
	}
}

func TestMigrateNative(t *testing.T) {
	s, c := newTest(t)
	addTestCert(t, c, "a.exemple.fr")
	s.Close()
	old := s.cfg.DataDir
	conf := filepath.Join(t.TempDir(), "server.json")
	os.WriteFile(conf, []byte(`{"hostnames":["certs.exemple.fr"],"data_dir":"/var/lib/certmanager"}`), 0o600)
	os.WriteFile(filepath.Join(old, "update-request.json"), nil, 0o600)
	before, _ := os.ReadFile(filepath.Join(old, dbFile))

	dir := t.TempDir()
	if err := MigrateNative(io.Discard, conf, old, dir, "Europe/Brussels"); err != nil {
		t.Fatal(err)
	}
	read := func(name string) string { b, _ := os.ReadFile(filepath.Join(dir, name)); return string(b) }
	if y := read("compose.yaml"); !strings.Contains(y, "network_mode: host") || !strings.Contains(y, "TZ: ${TZ}") || strings.Contains(y, "healthcheck") {
		t.Error(y)
	}
	if env := read(".env"); env != "CERTMANAGER_HOSTNAMES=certs.exemple.fr\nTZ=Europe/Brussels\n" {
		t.Error(env)
	}
	ca, _ := os.ReadFile(filepath.Join(old, "server-ca.crt"))
	if read("data/server-ca.key") == "" || read("data/server-ca.crt") != string(ca) {
		t.Error("l'autorité connue des agents n'est pas reprise")
	}
	if after, _ := os.ReadFile(filepath.Join(old, dbFile)); !bytes.Equal(before, after) {
		t.Error("anciennes données modifiées")
	}
	st, err := OpenStore(filepath.Join(dir, "data"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if len(st.View().Certificates) != 1 || len(st.View().badKeys(st)) != 0 {
		t.Error("certificat perdu")
	}
}
