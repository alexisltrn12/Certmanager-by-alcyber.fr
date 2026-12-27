//go:build linux

package agent

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"certmanager/internal/pki"
	"certmanager/internal/proto"
)

// Ces essais lancent de vrais conteneurs : CERTMANAGER_TEST_DOCKER=1 go test -run Docker ./internal/agent, en root.

type rig struct {
	t         *testing.T
	c         *Config
	dir, name string
	kind      string
}

func docker(t *testing.T, args ...string) string {
	t.Helper()
	var msg bytes.Buffer // à part : le téléchargement d'une image s'y affiche
	cmd := exec.Command("docker", args...)
	cmd.Stderr = &msg
	b, err := cmd.Output()
	if err != nil {
		t.Fatalf("docker %s : %v %s", strings.Join(args, " "), err, msg.Bytes())
	}
	return strings.TrimSpace(string(b))
}

func newRig(t *testing.T, kind string, files map[string]string) *rig {
	t.Helper()
	if os.Getenv("CERTMANAGER_TEST_DOCKER") == "" {
		t.Skip("CERTMANAGER_TEST_DOCKER n'est pas défini")
	}
	t.Parallel()
	dir := t.TempDir()
	os.Chmod(dir, 0o755)
	r := &rig{t: t, dir: dir, kind: kind, name: "certmanager-essai-" + strings.ToLower(strings.ReplaceAll(strings.TrimPrefix(t.Name(), "TestDocker"), "/", "-"))}
	r.c = &Config{dir: t.TempDir(), AllowedPaths: []string{dir}}
	write(t, dir, files)
	r.pair("certs/site")
	return r
}

func material(t *testing.T) (*proto.Bundle, *pki.Material) {
	t.Helper()
	b, m := bundle(t)
	b.Name = "site"
	return b, m
}

func (r *rig) pair(base string) {
	r.t.Helper()
	b, _ := material(r.t)
	write(r.t, r.dir, map[string]string{base + ".crt": b.LeafPEM, base + ".key": b.KeyPEM})
}

// start lance le conteneur ; DIR est remplacé par le dossier de l'essai.
func (r *rig) start(args ...string) {
	r.t.Helper()
	exec.Command("docker", "rm", "-f", r.name).Run()
	r.t.Cleanup(func() {
		if r.t.Failed() {
			b, _ := exec.Command("docker", "logs", "--tail", "20", r.name).CombinedOutput()
			r.t.Logf("%s", b)
		}
		exec.Command("docker", "rm", "-fv", r.name).Run()
	})
	all := []string{"run", "-d", "--name", r.name}
	for _, a := range args {
		all = append(all, strings.ReplaceAll(a, "DIR", r.dir))
	}
	docker(r.t, all...)
	for range 60 {
		time.Sleep(250 * time.Millisecond)
		if s := r.sites(true); len(s) > 0 && s[0].Problem != errSilent.Error() {
			return
		}
	}
}

func (r *rig) sites(quiet bool) (out []*site) {
	r.t.Helper()
	b, err := findContainer(r.t.Context(), r.kind, r.name)
	if err == nil {
		defer b.close()
		var w *webConf
		if w, err = r.c.readWeb(r.t.Context(), r.kind, false, b); err == nil {
			return r.c.sites(r.t.Context(), w)
		}
	}
	if !quiet {
		r.t.Fatal(err)
	}
	return nil
}

func (r *rig) one() *site {
	r.t.Helper()
	s := r.sites(false)
	if len(s) != 1 {
		r.t.Fatalf("%d sites", len(s))
	}
	return s[0]
}

func (r *rig) deployment() proto.Deployment {
	r.t.Helper()
	s := r.one()
	if s.ID == "" {
		r.t.Fatalf("site refusé : %s", s.Problem)
	}
	p := map[string]string{"site_id": s.ID, "site_name": s.Names[0], "container": s.Container, "cert_path": s.NewCert, "key_path": s.NewKey, "old_cert": s.Cert, "old_key": s.Key}
	if s.Chain != "" {
		p["chain_path"], p["old_chain"] = s.NewChain, s.Chain
	}
	return proto.Deployment{Kind: r.kind, Params: p}
}

func (r *rig) serves(want string) {
	r.t.Helper()
	s := r.one()
	for _, p := range s.probes {
		if p.got != want {
			r.t.Errorf("%s présente %q", p.addr, p.got)
		}
	}
	if len(s.probes) == 0 {
		r.t.Error("aucune adresse")
	}
}

func (r *rig) snapshot() map[string]string {
	out := map[string]string{}
	filepath.WalkDir(r.dir, func(p string, e os.DirEntry, err error) error {
		if err == nil && e.Type().IsRegular() {
			b, _ := os.ReadFile(p)
			out[p] = string(b)
		}
		return nil
	})
	return out
}

func (r *rig) unchanged(before map[string]string) {
	r.t.Helper()
	after := r.snapshot()
	for p, b := range before {
		if after[p] != b {
			r.t.Errorf("%s a changé : %s", p, after[p])
		}
	}
	for p := range after {
		if _, ok := before[p]; !ok {
			r.t.Errorf("%s est resté", p)
		}
	}
}

// cycle : gérer le site, renouveler, recréer le conteneur, renouveler encore, puis remettre comme avant.
func (r *rig) cycle(again func()) {
	r.t.Helper()
	before, old := r.snapshot(), r.one().probes[0].got
	d := r.deployment()
	for i := range 3 {
		b, m := material(r.t)
		if msg, err := r.c.applyFiles(r.t.Context(), d, b, m); err != nil {
			r.t.Fatalf("installation %d : %v", i+1, err)
		} else if !strings.Contains(msg, "site vérifié") {
			r.t.Error(msg)
		}
		r.serves(b.Fingerprint)
		if i == 1 && again != nil {
			again()
			r.serves(b.Fingerprint)
		}
	}
	d.Params["undo"] = "1"
	if again != nil { // le conteneur est neuf : rien n'attend un rechargement
		time.Sleep(time.Second)
	}
	if _, err := r.c.undoSite(r.t.Context(), d); err != nil {
		r.t.Fatal(err)
	}
	r.serves(old)
	r.unchanged(before)
}

const siteConf = `server {
    listen 443 ssl;
    server_name a.test;
    ssl_certificate     /etc/nginx/certs/site.crt; # le certificat
    ssl_certificate_key /etc/nginx/certs/site.key;
    location / { return 200 "ok"; }
}
`

var onlySite = map[string]string{"conf.d/default.conf": siteConf}

func TestDockerFolders(t *testing.T) {
	r := newRig(t, "nginx", onlySite)
	args := []string{"-p", "127.0.0.1::443", "-v", "DIR/conf.d:/etc/nginx/conf.d:ro", "-v", "DIR/certs:/etc/nginx/certs:ro", "nginx:alpine"}
	r.start(args...)
	r.cycle(func() { r.start(args...) })
}

// Le cas le plus courant dans les fichiers compose : la configuration est montée seule.
func TestDockerSingleFile(t *testing.T) {
	r := newRig(t, "nginx", map[string]string{"site.conf": siteConf})
	r.start("-v", "DIR/site.conf:/etc/nginx/conf.d/default.conf:ro", "-v", "DIR/certs:/etc/nginx/certs:ro", "nginx:1.29") // sans port publié
	r.cycle(nil)
}

func TestDockerCertbot(t *testing.T) {
	conf := strings.NewReplacer("/etc/nginx/certs/site.crt", "/etc/letsencrypt/live/a.test/fullchain.pem", "/etc/nginx/certs/site.key", "/etc/letsencrypt/live/a.test/privkey.pem").Replace(siteConf)
	r := newRig(t, "nginx", map[string]string{"conf.d/default.conf": conf})
	r.pair("le/archive/a.test/un")
	os.MkdirAll(r.dir+"/le/live/a.test", 0o755)
	os.Symlink("../../archive/a.test/un.crt", r.dir+"/le/live/a.test/fullchain.pem")
	os.Symlink("../../archive/a.test/un.key", r.dir+"/le/live/a.test/privkey.pem")
	r.start("-p", "127.0.0.1::443", "-v", "DIR/conf.d:/etc/nginx/conf.d", "-v", "DIR/le:/etc/letsencrypt:ro", "nginx:alpine")
	if s := r.one(); s.Cert != r.dir+"/le/live/a.test/fullchain.pem" || s.NewCert != r.dir+"/le/certmanager/a.test.crt" {
		t.Errorf("%s %s", s.Cert, s.NewCert)
	}
	r.cycle(nil)
}

func TestDockerUnprivileged(t *testing.T) {
	r := newRig(t, "nginx", map[string]string{"conf.d/default.conf": strings.ReplaceAll(siteConf, "443", "8443")})
	r.start("-p", "127.0.0.1::8443", "-v", "DIR/conf.d:/etc/nginx/conf.d:ro", "-v", "DIR/certs:/etc/nginx/certs:ro", "nginxinc/nginx-unprivileged:alpine")
	r.cycle(nil)
}

func TestDockerHostNamespaces(t *testing.T) {
	r := newRig(t, "nginx", map[string]string{"conf.d/default.conf": strings.ReplaceAll(siteConf, "443", "18443")})
	r.start("--network", "host", "--pid", "host", "-v", "DIR/conf.d:/etc/nginx/conf.d:ro", "-v", "DIR/certs:/etc/nginx/certs:ro", "nginx:alpine")
	if _, err := master(within(processes(), ""), "nginx"); err == nil {
		t.Error("le Nginx du conteneur est pris pour celui de la machine")
	}
	r.cycle(nil)
}

func TestDockerOtherConf(t *testing.T) {
	conf := "events {}\nhttp {\n" + siteConf + "}\n"
	r := newRig(t, "nginx", map[string]string{"web/perso.conf": strings.ReplaceAll(conf, "/etc/nginx/certs", "/web/ssl")})
	r.pair("web/ssl/site")
	r.start("-p", "127.0.0.1::443", "-v", "DIR/web:/web", "nginx:alpine", "nginx", "-c", "/web/perso.conf", "-g", "daemon off;")
	r.cycle(nil)
}

func TestDockerVolume(t *testing.T) {
	r := newRig(t, "nginx", onlySite)
	exec.Command("docker", "volume", "rm", "-f", r.name).Run()
	docker(t, "volume", "create", r.name)
	t.Cleanup(func() { exec.Command("docker", "volume", "rm", "-f", r.name).Run() })
	docker(t, "run", "--rm", "-v", r.name+":/v", "-v", r.dir+":/s", "nginx:alpine", "sh", "-c", "mkdir -p /v/conf.d; cp -r /etc/nginx/. /v/; cp /s/conf.d/* /v/conf.d/; cp -r /s/certs /v/")
	r.c.AllowedPaths = append(r.c.AllowedPaths, docker(t, "volume", "inspect", r.name, "-f", "{{.Mountpoint}}"))
	r.start("-p", "127.0.0.1::443", "-v", r.name+":/etc/nginx", "nginx:alpine")
	r.cycle(nil)
}

const apacheSite = `<VirtualHost *:443>
    ServerName a.test
    SSLEngine on
    SSLCertificateFile /certs/site.crt
    SSLCertificateKeyFile /certs/site.key
</VirtualHost>
`

func TestDockerHttpd(t *testing.T) {
	r := newRig(t, "apache", nil)
	conf := docker(t, "run", "--rm", "httpd:2.4", "sh", "-c", `sed -e 's/^#\(LoadModule .*mod_ssl.so\)/\1/' -e 's/^#\(LoadModule .*mod_socache_shmcb.so\)/\1/' conf/httpd.conf`)
	write(t, r.dir, map[string]string{"httpd.conf": conf + "\nServerName a.test\nListen 443\n" + apacheSite})
	r.start("-p", "127.0.0.1::443", "-v", "DIR/httpd.conf:/usr/local/apache2/conf/httpd.conf:ro", "-v", "DIR/certs:/certs:ro", "httpd:2.4")
	r.cycle(nil)
}

func TestDockerPhp(t *testing.T) {
	r := newRig(t, "apache", map[string]string{"site.conf": apacheSite})
	r.start("-p", "127.0.0.1::443", "-v", "DIR/site.conf:/etc/apache2/sites-enabled/site.conf:ro", "-v", "DIR/certs:/certs:ro", "php:8.4-apache", "sh", "-c", "a2enmod ssl && exec apache2-foreground")
	r.cycle(nil)
}

// Un certificat que Nginx refuse : tout est remis, y compris un fichier monté seul, et le site ne change pas.
func TestDockerRollback(t *testing.T) {
	r := newRig(t, "nginx", map[string]string{"site.conf": siteConf})
	r.start("-p", "127.0.0.1::443", "-v", "DIR/site.conf:/etc/nginx/conf.d/default.conf:ro", "-v", "DIR/certs:/etc/nginx/certs:ro", "nginx:alpine")
	before, old, d := r.snapshot(), r.one().probes[0].got, r.deployment()
	b, m := material(t)
	// L'agent réécrit le certificat et la clé à partir du contenu vérifié (m), plus des octets reçus.
	// Pour qu'un conteneur refuse le certificat, la clé de m doit cesser de correspondre à sa feuille.
	_, om := material(t)
	m.Key = om.Key
	if _, err := r.c.applyFiles(t.Context(), d, b, m); err == nil || !strings.Contains(err.Error(), "remis en place") || strings.Contains(err.Error(), "ATTENTION") {
		t.Fatal(err)
	}
	r.unchanged(before)
	r.serves(old)
	if exists(r.dir + "/certs/certmanager") {
		t.Error("dossier resté")
	}

	// La proposition n'est plus valable si la configuration change après l'accord.
	time.Sleep(3 * time.Second)
	d = r.deployment()
	f, _ := os.OpenFile(r.dir+"/site.conf", os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("# ajout\n")
	f.Close()
	b, m = material(t)
	time.Sleep(3 * time.Second)
	if _, err := r.c.applyFiles(t.Context(), d, b, m); err == nil {
		t.Error("configuration modifiée acceptée")
	}
	docker(t, "exec", r.name, "nginx", "-s", "reload")
	time.Sleep(3 * time.Second)
	if _, err := r.c.applyFiles(t.Context(), d, b, m); err == nil || !strings.Contains(err.Error(), "depuis votre accord") {
		t.Error(err)
	}

	// Arrêt brutal au milieu : le journal remet le fichier et recharge.
	d = r.deployment()
	before = r.snapshot()
	box, err := findContainer(t.Context(), "nginx", r.name)
	if err != nil {
		t.Fatal(err)
	}
	defer box.close()
	hook, _ := containerHook(box, "nginx")
	conf := r.dir + "/site.conf"
	in, _ := box.mountFor(conf)
	s, _ := in.snapshot(conf)
	if err := r.c.writeJournal("nginx", &siteChange{box: box, hook: hook}, []saved{s}, [][]byte{bytes.Repeat(s.data, 2)}); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(conf, s.data[:40], 0o644)
	if err := r.c.recoverSite(context.Background()); err != nil {
		t.Error(err)
	}
	r.unchanged(before)
	r.serves(old)

	// Conteneur arrêté : rien n'est écrit.
	docker(t, "stop", r.name)
	if _, err := r.c.applyFiles(t.Context(), d, b, m); err == nil || !strings.Contains(err.Error(), "n'est pas démarré") {
		t.Error(err)
	}
	r.unchanged(before)
}

func TestDockerRefused(t *testing.T) {
	if os.Getenv("CERTMANAGER_TEST_DOCKER") == "" {
		t.Skip("CERTMANAGER_TEST_DOCKER n'est pas défini")
	}
	certs, confs := "DIR/certs:/etc/nginx/certs:ro", "DIR/conf.d:/etc/nginx/conf.d"
	for name, x := range map[string]struct {
		args []string
		then func(*rig)
		want string
	}{
		"image":    {[]string{"-v", certs, "-v", "DIR/conf.d:/src", "nginx:alpine", "sh", "-c", "cp /src/* /etc/nginx/conf.d/; exec nginx -g 'daemon off;'"}, nil, "à l'intérieur du conteneur"},
		"cle":      {[]string{"-v", confs, "-v", "DIR/certs:/src", "nginx:alpine", "sh", "-c", "cp -r /src /etc/nginx/certs; exec nginx -g 'daemon off;'"}, nil, "à l'intérieur du conteneur"},
		"fichiers": {[]string{"-v", confs, "-v", "DIR/certs/site.crt:/etc/nginx/certs/site.crt", "-v", "DIR/certs/site.key:/etc/nginx/certs/site.key", "nginx:alpine"}, nil, "montez plutôt son dossier"},
		"modele":   {[]string{"-v", certs, "-v", confs, "-v", "DIR/modeles:/etc/nginx/templates", "nginx:alpine"}, nil, "à partir d'un modèle"},
		"ferme":    {[]string{"-v", certs, "-v", confs, "nginx:alpine"}, func(r *rig) { r.c.AllowedPaths = []string{"/etc/ssl"} }, "certagent allow DIR/conf.d DIR/certs"},
		"remplace": {[]string{"-v", certs, "-v", "DIR/conf.d/default.conf:/etc/nginx/conf.d/default.conf", "nginx:alpine"}, func(r *rig) {
			b, _ := os.ReadFile(r.dir + "/conf.d/default.conf")
			writeAtomic(r.dir+"/conf.d/default.conf", b, 0o644)
		}, "redémarrez le conteneur"},
		"partage": {[]string{"-v", certs, "-v", confs, "nginx:alpine"}, func(r *rig) {
			docker(r.t, "run", "-d", "--name", r.name+"-2", "-v", r.dir+":/tout", "nginx:alpine")
			r.t.Cleanup(func() { exec.Command("docker", "rm", "-fv", r.name+"-2").Run() })
			time.Sleep(time.Second)
		}, "sert aussi au conteneur"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, "nginx", map[string]string{"conf.d/default.conf": siteConf, "modeles/default.conf.template": siteConf})
			r.start(x.args...)
			if x.then != nil {
				x.then(r)
			}
			if s := r.one(); s.ID != "" || !strings.Contains(s.Problem, strings.ReplaceAll(x.want, "DIR", r.dir)) {
				t.Errorf("%q : %s", s.ID, s.Problem)
			}
		})
	}
}

// Un programme de la machine qui se range dans un groupe de contrôle au nom du conteneur n'est pas pris pour le sien.
func TestDockerImpostor(t *testing.T) {
	if os.Getenv("CERTMANAGER_TEST_IMPOSTOR") != "" { // lancé plus bas sous le nom nginx
		time.Sleep(2 * time.Minute)
		return
	}
	r := newRig(t, "nginx", map[string]string{"conf.d/site.conf": "server { listen 443 ssl; server_name site; ssl_certificate /etc/nginx/certs/site.crt; ssl_certificate_key /etc/nginx/certs/site.key; }\n"})
	b, err := os.ReadFile("/proc/self/exe")
	fake := filepath.Join(r.dir, "nginx")
	if err := errors.Join(err, os.WriteFile(fake, b, 0o755)); err != nil {
		t.Fatal(err)
	}
	id := docker(t, "run", "-d", "--name", r.name, "nginx:alpine")
	t.Cleanup(func() { exec.Command("docker", "rm", "-fv", r.name).Run() })

	group := "/sys/fs/cgroup"
	if !exists(group + "/cgroup.procs") { // cgroup v1
		group += "/systemd"
	}
	group = filepath.Join(group, "essai-"+id)
	if err := os.Mkdir(group, 0o755); err != nil {
		t.Skip(err)
	}
	cmd := exec.Command(fake, "-test.run=^TestDockerImpostor$")
	cmd.Env = append(os.Environ(), "CERTMANAGER_TEST_IMPOSTOR=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait(); os.Remove(group) })
	if err := os.WriteFile(filepath.Join(group, "cgroup.procs"), []byte(strconv.Itoa(cmd.Process.Pid)), 0); err != nil {
		t.Skip(err)
	}
	if got := containerOf("/proc/" + strconv.Itoa(cmd.Process.Pid)); got != id {
		t.Fatalf("groupe de contrôle %q", got)
	}
	var box *container
	for range 40 {
		if box, err = findContainer(t.Context(), "nginx", r.name); err == nil {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer box.close()
	if box.pid == cmd.Process.Pid || len(within(processes(), id)) <= len(box.own(processes())) {
		t.Error("programme de la machine pris pour celui du conteneur")
	}
}
