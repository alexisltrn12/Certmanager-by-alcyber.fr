package agent

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

func dockerBin() string { return first("docker", "/usr/bin/docker", "/snap/bin/docker") }

// inspected est la partie utile de « docker inspect ».
type inspected struct {
	Name  string
	State struct {
		Running, Paused bool
		Pid             int
	}
	Mounts []struct{ Type, Source, Destination string }
	Config struct {
		Image  string
		Labels map[string]string
		Env    []string
	}
	HostConfig      struct{ NetworkMode string }
	NetworkSettings struct {
		Ports    map[string][]struct{ HostIp, HostPort string }
		Networks map[string]struct{ IPAddress string }
	}
}

var errUnknownContainer = errors.New("conteneur inconnu de Docker")

func inspect(ctx context.Context, ref string) (*inspected, error) {
	bin := dockerBin()
	if bin == "" {
		return nil, errUnknownContainer
	}
	cmd := exec.CommandContext(ctx, bin, "container", "inspect", ref)
	b, err := cmd.Output()
	var out []inspected
	if err != nil {
		var x *exec.ExitError
		if errors.As(err, &x) {
			if strings.Contains(strings.ToLower(string(x.Stderr)), "no such") {
				return nil, errUnknownContainer
			}
			return nil, fmt.Errorf("Docker a répondu : %s", tail(strings.TrimSpace(strings.ToValidUTF8(string(x.Stderr), "?"))))
		}
		return nil, err
	}
	if err := json.Unmarshal(b, &out); err != nil || len(out) != 1 {
		return nil, errUnusual
	}
	return &out[0], nil
}

func containerRunning(ctx context.Context, name string) bool {
	x, err := inspect(ctx, name)
	return err == nil && x.State.Running
}

// containers trouve les Nginx et les Apache qui tournent dans Docker ; other signale ceux qu'un autre outil fait tourner.
func containers(ctx context.Context, ps []process) (out []*container, other bool, err error) {
	seen := map[string]bool{}
	for _, kind := range []string{"nginx", "apache"} {
		for _, p := range ps {
			if !p.outside || !slices.Contains(webNames[kind], p.comm) || seen[p.container+kind] {
				continue
			}
			seen[p.container+kind] = true
			if p.container == "" {
				other = true
				continue
			}
			x, e := inspect(ctx, p.container)
			if errors.Is(e, errUnknownContainer) {
				other = true
				continue
			}
			if e != nil {
				err = e
				continue
			}
			b := &container{id: p.container, kind: kind}
			if !b.locate(x.State.Pid) {
				continue // il vient de s'arrêter
			}
			if !slices.ContainsFunc(b.own(ps), func(q process) bool { return slices.Contains(webNames[kind], q.comm) }) {
				other = true
				continue
			}
			e = b.fill(x, ps)
			if e != nil {
				err = errors.Join(err, fmt.Errorf("%s : %w", strings.TrimPrefix(x.Name, "/"), e))
				continue
			}
			out = append(out, b)
		}
	}
	slices.SortFunc(out, func(a, b *container) int { return cmp.Compare(a.name, b.name) })
	for _, b := range out {
		b.peers = out
	}
	return
}

// locate retient les espaces de noms du conteneur, à partir du processus que Docker y a lancé.
func (b *container) locate(pid int) bool {
	if pid <= 0 {
		return false
	}
	var err1, err2 error
	b.pidNS, err1 = os.Readlink(fmt.Sprintf("/proc/%d/ns/pid", pid))
	b.mntNS, err2 = os.Readlink(fmt.Sprintf("/proc/%d/ns/mnt", pid))
	return err1 == nil && err2 == nil
}

// own ne garde que les processus du conteneur. Le nom du groupe de contrôle ne suffit pas : un utilisateur de la machine
// peut en créer un au même nom. Il ne peut pas, en revanche, entrer dans les espaces de noms du conteneur.
func (b *container) own(ps []process) (out []process) {
	mine, _ := os.Readlink("/proc/self/ns/pid")
	for _, p := range within(ps, b.id) {
		if p.mntNS == b.mntNS || p.pidNS == b.pidNS && p.pidNS != mine {
			out = append(out, p)
		}
	}
	return
}

func (b *container) fill(x *inspected, ps []process) error {
	m, err := master(b.own(ps), b.kind)
	if err != nil {
		return err
	}
	b.name, b.image, b.labels = strings.TrimPrefix(x.Name, "/"), x.Config.Image, x.Config.Labels
	b.host, b.ports = x.HostConfig.NetworkMode == "host", map[string][]string{}
	b.pid, b.exe, b.cmd = m.pid, m.exe, m.cmd
	for _, v := range x.Mounts {
		n := mount{Dst: path.Clean(v.Destination)}
		if v.Type == "bind" || v.Type == "volume" {
			n.Src = v.Source
			if n.Src != "" {
				n.Src = filepath.Clean(n.Src)
				st, err := os.Stat(n.Src)
				n.File = err == nil && !st.IsDir()
			}
		}
		b.mounts = append(b.mounts, n)
	}
	slices.SortStableFunc(b.mounts, func(a, c mount) int { return len(c.Dst) - len(a.Dst) })
	for port, list := range x.NetworkSettings.Ports {
		p, ok := strings.CutSuffix(port, "/tcp")
		for _, a := range list {
			if ok && a.HostPort != "" {
				b.ports[p] = add(b.ports[p], published(a.HostIp, a.HostPort))
			}
		}
		slices.Sort(b.ports[p])
	}
	names := []string{}
	for n := range x.NetworkSettings.Networks {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		if b.ip == "" {
			b.ip = x.NetworkSettings.Networks[n].IPAddress
		}
	}
	if b.kind == "nginx" {
		b.templates = "/etc/nginx/templates"
		for _, e := range x.Config.Env {
			if v, ok := strings.CutPrefix(e, "NGINX_ENVSUBST_TEMPLATE_DIR="); ok && v != "" {
				b.templates = v
			}
		}
	}
	b.uid, b.gid = owner(m.pid)
	if b.root, err = os.OpenRoot(fmt.Sprintf("/proc/%d/root", m.pid)); err != nil {
		return err
	}
	for i := range b.mounts {
		if n := &b.mounts[i]; n.File {
			st, err := b.stat(n.Dst)
			if err != nil {
				n.Src = "" // inutilisable
				continue
			}
			n.Ino = inode(st)
		}
	}
	return nil
}

// owner donne le compte effectif d'un processus, tel que la machine le voit.
func owner(pid int) (uid, gid int) {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	for line := range strings.Lines(string(b)) {
		if f := strings.Fields(line); len(f) > 2 {
			switch f[0] {
			case "Uid:":
				uid, _ = strconv.Atoi(f[2])
			case "Gid:":
				gid, _ = strconv.Atoi(f[2])
			}
		}
	}
	return
}

// findContainer retrouve par son nom un conteneur en service : Docker lui donne un nouvel identifiant à chaque création.
func findContainer(ctx context.Context, kind, name string) (*container, error) {
	list, _, err := containers(ctx, processes())
	var found *container
	for _, b := range list {
		if b.name == name && b.kind == kind {
			found = b
		} else {
			b.close()
		}
	}
	switch {
	case found != nil:
		return found, nil
	case err != nil:
		return nil, err
	}
	return nil, fmt.Errorf("le conteneur %s n'est pas démarré, ou n'existe plus", name)
}

// containerHook donne les commandes à lancer dans le conteneur. Elles viennent du programme qui y tourne, jamais du serveur.
func containerHook(b *container, kind string) (Hook, error) {
	bin := b.exe
	if !path.IsAbs(bin) || strings.HasSuffix(bin, " (deleted)") {
		return Hook{}, errUnusual
	}
	reload := []string{"-s", "reload"}
	if kind == "apache" {
		reload = []string{"-k", "graceful"}
		if path.Base(bin) == "apache2" { // Debian : ce script charge les variables dont la configuration a besoin
			bin = "apache2ctl"
		}
	}
	base := []string{dockerBin(), "exec", b.name, bin}
	args := b.cmd + " "
	if o := optionC.FindStringSubmatch(args); o != nil && kind == "nginx" {
		base = append(base, "-c", o[1])
	}
	return Hook{Test: append(slices.Clone(base), "-t"), Reload: append(slices.Clone(base), reload...)}, nil
}
