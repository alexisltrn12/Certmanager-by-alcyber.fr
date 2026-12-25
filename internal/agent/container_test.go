//go:build linux

package agent

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Le « conteneur » est ici un dossier : root est ce qu'il voit, src un dossier de la machine qui y est monté (par un lien physique).
func fakeBox(t *testing.T, mounts ...mount) (*container, string) {
	t.Helper()
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return &container{name: "web", root: root, mounts: mounts}, dir
}

func TestContainerLinks(t *testing.T) {
	b, dir := fakeBox(t)
	write(t, dir, map[string]string{"etc/nginx/a.conf": "a", "etc/shadow": "celui du conteneur", "srv/x/b.conf": "b", "srv/x/.cache.conf": ""})
	os.Symlink("/etc/shadow", filepath.Join(dir, "etc/nginx/abs.conf"))
	os.Symlink("../../../../../etc/shadow", filepath.Join(dir, "etc/nginx/haut.conf"))
	os.Symlink("/srv/x", filepath.Join(dir, "etc/nginx/dossier"))
	os.Symlink("boucle", filepath.Join(dir, "etc/nginx/boucle"))
	for p, want := range map[string]string{"/etc/nginx/a.conf": "a", "/etc/nginx/abs.conf": "celui du conteneur", "/etc/nginx/haut.conf": "celui du conteneur", "/etc/nginx/dossier/b.conf": "b"} {
		if f, err := b.read(p); err != nil || string(f.data) != want {
			t.Errorf("%s : %v %v", p, f, err)
		}
	}
	if _, err := b.resolve("/etc/nginx/boucle"); err == nil {
		t.Error("boucle suivie")
	}
	if _, err := b.read("/etc/rien"); !errors.Is(err, fs.ErrNotExist) {
		t.Error(err)
	}
	if got, err := b.glob("/etc/nginx/dossier/*.conf"); err != nil || !slices.Equal(got, []string{"/etc/nginx/dossier/b.conf"}) {
		t.Errorf("%v %v", got, err)
	}
}

func TestContainerPaths(t *testing.T) {
	b := &container{mounts: []mount{{Src: "", Dst: "/etc/nginx/tmp"}, {Src: "/opt/w/site.conf", Dst: "/etc/nginx/x.conf", File: true}, {Src: "/opt/w", Dst: "/etc/nginx"}}}
	for in, host := range map[string]string{"/etc/nginx/a/b": "/opt/w/a/b", "/etc/nginx/x.conf": "/opt/w/site.conf", "/etc/nginx/tmp/a": "", "/etc/nginxx": "", "/etc": "", "/etc/nginx": "/opt/w"} {
		if got, _ := b.mapped(in); got != host {
			t.Errorf("%s : %q", in, got)
		}
		if host != "" && b.inside(host) != in {
			t.Errorf("%s : %q", host, b.inside(host))
		}
	}
	for _, p := range []string{"/opt/w/tmp/a", "/opt/ww", "/opt/w/../x", ""} { // le premier est caché par un autre montage
		if got := b.inside(p); got != "" {
			t.Errorf("%s : %s", p, got)
		}
	}
}

func TestContainerReach(t *testing.T) {
	b := &container{ip: "172.17.0.2", ports: map[string][]string{"443": {"127.0.0.1:8443", "192.0.2.1:443"}}}
	if got := b.reach([]string{"127.0.0.1:443", "[::1]:443"}); !slices.Equal(got, []string{"127.0.0.1:8443", "192.0.2.1:443"}) {
		t.Error(got)
	}
	if got := b.reach([]string{"127.0.0.1:444", "[::1]:444"}); !slices.Equal(got, []string{"172.17.0.2:444"}) {
		t.Error(got)
	}
	if got := (&container{host: true}).reach([]string{"127.0.0.1:443"}); !slices.Equal(got, []string{"127.0.0.1:443"}) {
		t.Error(got)
	}
}

// Un fichier monté seul garde son inode ; dans un dossier monté, un lien posé par le conteneur ne mène pas ailleurs.
func TestMountWrite(t *testing.T) {
	out, src := t.TempDir(), t.TempDir()
	one := filepath.Join(src, "a.conf")
	os.WriteFile(one, []byte("un contenu plus long"), 0o640)
	before, _ := os.Stat(one)
	m := &mount{Src: one, Dst: "/x", File: true}
	s, err := m.snapshot(one)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.replace(one, []byte("court"), 0o600, nil); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(one)
	if b, _ := os.ReadFile(one); !os.SameFile(before, after) || string(b) != "court" || after.Mode() != before.Mode() {
		t.Errorf("%s %v", b, after.Mode())
	}
	if err := s.restore(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(one); string(b) != "un contenu plus long" {
		t.Errorf("%s", b)
	}

	d := &mount{Src: src, Dst: "/etc/x"}
	os.Symlink(out, filepath.Join(src, "piege"))
	os.WriteFile(filepath.Join(out, "cle"), []byte("machine"), 0o600)
	p := filepath.Join(src, "piege", "cle")
	if _, err := d.snapshot(p); err == nil {
		t.Error("fichier de la machine lu à travers un lien")
	}
	if err := d.replace(p, []byte("x"), 0o600, nil); err == nil {
		t.Error("fichier de la machine écrit à travers un lien")
	}
	if err := d.remove(p); err == nil {
		t.Error("fichier de la machine effacé à travers un lien")
	}
	if err := d.mkdir(filepath.Join(src, "piege", "d")); err == nil {
		t.Error("dossier créé à travers un lien")
	}
	if b, _ := os.ReadFile(filepath.Join(out, "cle")); string(b) != "machine" {
		t.Error("fichier de la machine modifié")
	}
}

// Un arrêt au milieu de l'écriture sur place laisse un fichier incomplet : il est remis comme avant.
func TestJournalPartial(t *testing.T) {
	dir := t.TempDir()
	c := &Config{dir: dir}
	conf := filepath.Join(dir, "site.conf")
	m := &mount{Src: conf, Dst: "/x", File: true}
	for text, want := range map[string]string{"nouv": "ancien", "": "ancien", "nouveau": "ancien", "à la main": "à la main"} {
		os.WriteFile(conf, []byte("ancien"), 0o644)
		s, _ := m.snapshot(conf)
		if err := c.writeJournal("nginx", &siteChange{box: &container{name: "conteneur-absent"}}, []saved{s}, [][]byte{[]byte("nouveau")}); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(conf, []byte(text), 0o644)
		if err := c.recoverSite(t.Context()); err != nil {
			t.Error(err)
		}
		if b, _ := os.ReadFile(conf); string(b) != want {
			t.Errorf("après %q : %q", text, b)
		}
	}
}

func TestContainerRefusal(t *testing.T) {
	for image, ok := range map[string]bool{"nginx:1.29": true, "nginxproxy/nginx-proxy:alpine": false, "jc21/nginx-proxy-manager": false, "ghcr.io/mailcow/nginx:1.30.9-1": false, "httpd": true} {
		if err := (&container{image: image}).refusal(); (err == nil) != ok {
			t.Errorf("%s : %v", image, err)
		}
	}
	if (&container{labels: map[string]string{"com.docker.swarm.service.name": "web"}}).refusal() == nil {
		t.Error("Swarm accepté")
	}
}

func TestAllow(t *testing.T) {
	dir, web := t.TempDir(), t.TempDir()
	os.Symlink("/", filepath.Join(web, "racine"))
	if err := saveJSON(filepath.Join(dir, "agent.json"), &Config{Server: "https://x", AllowedPaths: []string{"/etc/ssl"}, P12Password: "secret"}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/", "/etc/..", web + "/racine", "relatif", web + "/absent", dir + "/agent.json"} {
		if Allow(dir, []string{web, p}) == nil {
			t.Errorf("%s accepté", p)
		}
	}
	if err := errors.Join(Allow(dir, []string{web}), Allow(dir, []string{web + "/"})); err != nil {
		t.Fatal(err)
	}
	c, err := Load(dir)
	if err != nil || strings.Join(c.AllowedPaths, " ") != "/etc/ssl "+web || c.P12Password != "secret" {
		t.Errorf("%+v %v", c, err)
	}
}

func TestCgroupContainer(t *testing.T) {
	id, outer := strings.Repeat("0a", 32), strings.Repeat("1b", 32)
	for text, want := range map[string]string{
		"0::/system.slice/docker-" + id + ".scope\n":                         id, // systemd, cgroup v2
		"0::/docker/" + id + "\n":                                            id, // cgroupfs
		"4:memory:/docker/" + id + "\n0::/\n":                                id, // cgroup v1
		"0::/docker/" + outer + "/docker/" + id + "\n":                       id, // Docker dans Docker
		"0::/system.slice/nginx.service\n":                                   "",
		"0::/user.slice/user-1000.slice/session-3.scope\n0::/lxc/web/init\n": "",
	} {
		if got := cgroupContainer(text); got != want {
			t.Errorf("%q : %q", text, got)
		}
	}
}

// Un tube nommé ne rend jamais la main à qui l'ouvre simplement.
func TestReadNeverWaits(t *testing.T) {
	b, dir := fakeBox(t)
	p := filepath.Join(dir, "tube")
	if err := syscall.Mkfifo(p, 0o644); err != nil {
		t.Fatal(err)
	}
	m := &mount{Src: p, Dst: "/tube", File: true}
	for name, fn := range map[string]func() error{
		"conteneur":  func() error { _, err := b.read("/tube"); return err },
		"motif":      func() error { _, err := b.glob("/tube/*.conf"); return err },
		"certificat": func() error { _, err := loadPair(p, p, ""); return err },
		"machine":    func() error { _, err := readConf(p); return err },
		"sauvegarde": func() error { _, err := m.snapshot(p); return err },
		"remplacé":   func() error { return m.replace(p, []byte("x"), 0o600, nil) },
	} {
		done := make(chan error, 1)
		go func() { done <- fn() }()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("%s : tube accepté", name)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s : bloqué", name)
		}
	}
}

// Un fichier monté seul, remplacé par un lien, ne mène pas à un autre fichier de la machine.
func TestSingleFileSwapped(t *testing.T) {
	dir := t.TempDir()
	one, other := filepath.Join(dir, "a.conf"), filepath.Join(dir, "autre")
	write(t, dir, map[string]string{"a.conf": "a", "autre": "machine"})
	st, _ := os.Stat(one)
	m := &mount{Src: one, Dst: "/a.conf", File: true, Ino: inode(st)}
	if s, err := m.snapshot(one); err != nil || string(s.data) != "a" {
		t.Fatal(err)
	}
	os.Remove(one)
	os.Symlink(other, one)
	if _, err := m.snapshot(one); err == nil {
		t.Error("autre fichier lu")
	}
	if err := m.replace(one, []byte("x"), 0o600, nil); err == nil {
		t.Error("autre fichier écrit")
	}
	if b, _ := os.ReadFile(other); string(b) != "machine" {
		t.Errorf("%s", b)
	}
}

func TestContainerOwn(t *testing.T) {
	mine, _ := os.Readlink("/proc/self/ns/pid")
	b := &container{id: "c", pidNS: "p1", mntNS: "m1"}
	ps := []process{
		{pid: 1, container: "c", outside: true, pidNS: "p1", mntNS: "m1"},
		{pid: 2, container: "c", outside: true, pidNS: "p1", mntNS: "m2"}, // PrivateTmp de systemd
		{pid: 3, container: "c", outside: true, pidNS: mine, mntNS: "m0"}, // même groupe de contrôle seulement
		{pid: 4, container: "d", outside: true, pidNS: "p1", mntNS: "m1"},
	}
	pids := func() (out []int) {
		for _, p := range b.own(ps) {
			out = append(out, p.pid)
		}
		return
	}
	if got := pids(); !slices.Equal(got, []int{1, 2}) {
		t.Error(got)
	}
	b.pidNS, b.mntNS = mine, "m1" // --pid=host
	if got := pids(); !slices.Equal(got, []int{1}) {
		t.Error(got)
	}
}

func TestRunOutLimit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if _, err := runOut(ctx, []string{"cat", "/dev/zero"}); err == nil || ctx.Err() != nil {
		t.Error(err, ctx.Err())
	}
	if out, err := runOut(ctx, []string{"echo", "a"}); err != nil || out != "a\n" {
		t.Error(out, err)
	}
}
