package agent

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"certmanager/internal/proto"
)

// ---- Processus ----

type process struct {
	pid, ppid int
	comm, cmd string
	exe       string
	started   time.Time
	outside   bool // dans un conteneur
}

func processes() (out []process) {
	mine, _ := os.Readlink("/proc/self/ns/pid")
	boot := bootTime()
	dirs, _ := filepath.Glob("/proc/[0-9]*")
	for _, dir := range dirs {
		b, err := os.ReadFile(dir + "/stat")
		if err != nil {
			continue
		}
		// Le nom, entre parenthèses, peut contenir des espaces.
		text := string(b)
		a, z := strings.IndexByte(text, '('), strings.LastIndexByte(text, ')')
		if a < 0 || z < a {
			continue
		}
		f := strings.Fields(text[z+1:])
		if len(f) < 20 {
			continue
		}
		p := process{comm: text[a+1 : z]}
		p.pid, _ = strconv.Atoi(filepath.Base(dir))
		p.ppid, _ = strconv.Atoi(f[1])
		ticks, _ := strconv.ParseInt(f[19], 10, 64)
		p.started = boot.Add(time.Duration(ticks) * 10 * time.Millisecond) // 100 par seconde sur Linux
		cmd, _ := os.ReadFile(dir + "/cmdline")
		p.cmd = strings.TrimSpace(strings.ReplaceAll(string(cmd), "\x00", " "))
		p.exe, _ = os.Readlink(dir + "/exe")
		ns, err := os.Readlink(dir + "/ns/pid")
		p.outside = err == nil && ns != mine
		out = append(out, p)
	}
	return
}

// bootTime ne lit pas /proc/stat, qui n'est pas fiable dans un conteneur LXC.
func bootTime() time.Time {
	var ts syscall.Timespec
	const clockBoottime = 7
	if _, _, e := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, clockBoottime, uintptr(unsafe.Pointer(&ts)), 0); e != 0 {
		return time.Time{}
	}
	return time.Now().Add(-time.Duration(ts.Nano()))
}

var webNames = map[string][]string{"nginx": {"nginx"}, "apache": {"apache2", "httpd"}}

// master trouve le processus principal du service installé sur cette machine.
func master(ps []process, kind string) (process, error) {
	var found []process
	for _, p := range ps {
		if p.outside || !slices.Contains(webNames[kind], p.comm) {
			continue
		}
		if kind == "nginx" && !strings.HasPrefix(p.cmd, "nginx: master process") {
			continue
		}
		if kind == "apache" && slices.ContainsFunc(ps, func(q process) bool { return q.pid == p.ppid && slices.Contains(webNames[kind], q.comm) }) {
			continue
		}
		found = append(found, p)
	}
	label := kindLabel(kind)
	switch len(found) {
	case 0:
		return process{}, fmt.Errorf("%s n'est pas démarré", label)
	case 1:
		return found[0], nil
	}
	return process{}, fmt.Errorf("plusieurs %s tournent sur cette machine", label)
}

func kindLabel(kind string) string {
	if kind == "nginx" {
		return "Nginx"
	}
	return "Apache"
}

// ---- Lire la configuration ----

// apacheBin choisit le programme qui accepte des options : sur Red Hat, apachectl n'en accepte plus.
func apacheBin() string {
	return first("apache2ctl", "/usr/sbin/apache2ctl", "httpd", "/usr/sbin/httpd")
}

func webBin(kind string) string {
	if kind == "nginx" {
		return first("nginx", "/usr/sbin/nginx")
	}
	return apacheBin()
}

var optionC = regexp.MustCompile(`\s-[cf]\s*(\S+)`)

// readWeb lit la configuration en service. Avec strict, elle doit aussi être celle qui est chargée : sinon,
// recharger activerait des changements que quelqu'un d'autre n'a pas terminés.
func (c *Config) readWeb(ctx context.Context, kind string, strict bool) (*webConf, error) {
	if kind != "nginx" && kind != "apache" {
		return nil, fmt.Errorf("type %q inconnu", kind)
	}
	bin := webBin(kind)
	if bin == "" {
		return nil, fmt.Errorf("%s introuvable sur ce serveur", kindLabel(kind))
	}
	ps := processes()
	m, err := master(ps, kind)
	if err != nil {
		return nil, err
	}
	var w *webConf
	var seen []string // fichiers lus par le service lui-même
	var loaded time.Time
	if kind == "nginx" {
		if real, _ := filepath.EvalSymlinks(bin); strings.TrimSuffix(m.exe, " (deleted)") != real {
			return nil, errors.New("le Nginx en service n'est pas celui du système")
		}
		out, err := runFull(ctx, []string{bin, "-T"})
		if err != nil {
			return nil, fmt.Errorf("Nginx refuse sa configuration actuelle : %w", err)
		}
		for line := range strings.SplitSeq(out, "\n") {
			if p, ok := strings.CutPrefix(line, "# configuration file "); ok && strings.HasSuffix(p, ":") {
				seen = append(seen, strings.TrimSuffix(p, ":"))
			}
		}
		if len(seen) == 0 {
			return nil, errUnusual
		}
		args := m.cmd + " "
		if o := optionC.FindStringSubmatch(args); o != nil && filepath.Clean(o[1]) != filepath.Clean(seen[0]) || strings.Contains(args, " -p ") {
			return nil, errUnusual
		}
		if w, err = readNginx(seen[0]); err != nil {
			return nil, err
		}
		for _, p := range ps { // les processus de travail sont remplacés à chaque rechargement
			if p.ppid == m.pid && strings.HasPrefix(p.cmd, "nginx: worker process") && !strings.Contains(p.cmd, "shutting down") && (loaded.IsZero() || p.started.Before(loaded)) {
				loaded = p.started
			}
		}
	} else {
		out, err := runFull(ctx, []string{bin, "-t", "-D", "DUMP_INCLUDES", "-D", "DUMP_RUN_CFG", "-D", "DUMP_MODULES"})
		if err != nil {
			return nil, fmt.Errorf("Apache refuse sa configuration actuelle : %w", err)
		}
		var root, main, pid string
		modules, defines := map[string]bool{}, map[string]bool{}
		sc := bufio.NewScanner(strings.NewReader(out))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if x := regexp.MustCompile(`^\((\*|\d+)\) (/.*)$`).FindStringSubmatch(line); x != nil {
				seen = append(seen, x[2])
				if x[1] == "*" {
					main = x[2]
				}
			} else if x := regexp.MustCompile(`^(\w+_module) \((static|shared)\)$`).FindStringSubmatch(line); x != nil {
				modules[x[1]] = true
			} else if x := regexp.MustCompile(`^Define: ([^=]+)`).FindStringSubmatch(line); x != nil {
				defines[x[1]] = true
			} else if x := regexp.MustCompile(`^(ServerRoot|PidFile): "(.*)"$`).FindStringSubmatch(line); x != nil {
				if x[1] == "PidFile" {
					pid = x[2]
				} else {
					root = x[2]
				}
			}
		}
		if root == "" || main == "" || len(modules) == 0 {
			return nil, errUnusual
		}
		if o := optionC.FindStringSubmatch(m.cmd + " "); o != nil && filepath.Clean(o[1]) != filepath.Clean(main) {
			return nil, errUnusual
		}
		if w, err = readApache(root, main, modules, defines); err != nil {
			return nil, err
		}
		if st, err := os.Stat(pid); err == nil { // réécrit à chaque rechargement
			loaded = st.ModTime()
		}
	}
	// Notre lecture doit retrouver exactement les fichiers que le service annonce.
	if !slices.Equal(fileSet(seen), fileSet(w.paths())) {
		return nil, errUnusual
	}
	if !strict {
		return w, nil
	}
	if loaded.IsZero() {
		return nil, errUnusual
	}
	if p := w.changedSince(loaded.Add(2 * time.Second)); p != "" { // précision des horloges
		return nil, fmt.Errorf("%s a été modifié depuis le dernier rechargement de %s. Rechargez-le d'abord vous-même, pour que Certmanager n'active que le nouveau certificat", p, kindLabel(kind))
	}
	if slices.ContainsFunc(ps, func(p process) bool { return !p.outside && p.comm == "certbot" }) {
		return nil, errors.New("Certbot est en train de travailler sur cette machine : réessayez dans quelques minutes")
	}
	return w, nil
}

func (w *webConf) paths() (out []string) {
	for _, f := range w.files {
		out = append(out, f.path)
	}
	return
}

func fileSet(list []string) []string {
	out := []string{}
	for _, p := range list {
		out = append(out, filepath.Clean(p))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (w *webConf) changedSince(t time.Time) string {
	paths := []string{}
	for _, f := range w.files {
		paths = append(paths, f.path, f.real)
	}
	for d := range w.dirs {
		paths = append(paths, d)
	}
	for _, p := range paths {
		st, err := os.Lstat(p)
		if err != nil {
			continue
		}
		s, ok := st.Sys().(*syscall.Stat_t)
		if ok && time.Unix(s.Ctim.Unix()).After(t) || st.ModTime().After(t) {
			return p
		}
	}
	return ""
}

// ---- Analyse ----

func (c *Config) webSites(ctx context.Context) (out []proto.Site, notes []string) {
	ps := processes()
	for _, kind := range []string{"nginx", "apache"} {
		if webBin(kind) == "" {
			continue
		}
		if _, err := master(ps, kind); err != nil && !slices.ContainsFunc(ps, func(p process) bool { return !p.outside && slices.Contains(webNames[kind], p.comm) }) {
			continue // installé mais arrêté : rien à signaler
		}
		w, err := c.readWeb(ctx, kind, false)
		if err != nil {
			notes = append(notes, fmt.Sprintf("Sites de %s non lus : %v", kindLabel(kind), err))
			continue
		}
		for _, s := range c.sites(ctx, w) {
			if len(out) == proto.MaxSites {
				break
			}
			out = append(out, s.Site)
		}
	}
	if slices.ContainsFunc(ps, func(p process) bool {
		return p.comm == "docker-proxy" || p.outside && slices.Contains([]string{"nginx", "apache2", "httpd", "caddy", "traefik", "haproxy"}, p.comm)
	}) {
		notes = append(notes, "Des services tournent aussi dans des conteneurs (Docker…) : Certmanager n'y touche pas.")
	}
	return
}

// certbotUse liste les certificats de Certbot et les fichiers qui les désignent encore.
func certbotUse(ctx context.Context) (out []proto.Certbot) {
	confs, _ := filepath.Glob("/etc/letsencrypt/renewal/*.conf")
	if len(confs) == 0 {
		return nil
	}
	text := map[string]string{}
	read := func(path string, e fs.DirEntry, err error) error {
		if ctx.Err() != nil || len(text) > maxScanFiles {
			return fs.SkipAll
		}
		if err != nil || path == "/etc/letsencrypt" || path == "/etc/certagent" {
			if e != nil && e.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if st, err := os.Stat(path); err != nil || !st.Mode().IsRegular() || st.Size() > maxScanSize {
			return nil
		}
		b, _ := os.ReadFile(path)
		if strings.Contains(string(b), "/etc/letsencrypt/") {
			text[path] = uncomment(string(b))
		}
		return nil
	}
	filepath.WalkDir("/etc", read)
	filepath.WalkDir("/etc/letsencrypt/renewal-hooks", read)
	complete := ctx.Err() == nil && len(text) <= maxScanFiles
	for _, conf := range confs {
		x := proto.Certbot{Name: strings.TrimSuffix(filepath.Base(conf), ".conf"), UsedBy: []string{}}
		for path, t := range text {
			if strings.Contains(t, "/etc/letsencrypt/live/"+x.Name+"/") || strings.Contains(t, "/etc/letsencrypt/archive/"+x.Name+"/") {
				x.UsedBy = append(x.UsedBy, path)
			}
		}
		// Une action après renouvellement copie souvent le certificat ailleurs.
		if b, err := os.ReadFile(conf); err == nil && strings.Contains(uncomment(string(b)), "renew_hook") {
			x.UsedBy = append(x.UsedBy, conf)
		}
		slices.Sort(x.UsedBy)
		x.UsedBy = x.UsedBy[:min(len(x.UsedBy), 10)]
		if complete && len(out) < 200 {
			out = append(out, x)
		}
	}
	return
}

func uncomment(s string) string {
	var out strings.Builder
	for line := range strings.Lines(s) {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			out.WriteString(line)
		}
	}
	return out.String()
}
