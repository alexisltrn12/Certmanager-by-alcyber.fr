package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"strconv"
	"syscall"

	"certmanager/internal/pki"
	"certmanager/internal/proto"
)

// openNow évite d'attendre à l'ouverture d'un tube nommé.
const openNow = syscall.O_NONBLOCK

func inode(st os.FileInfo) uint64 {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return s.Ino
	}
	return 0
}

// sameOwner reprend le propriétaire et les attributs du fichier remplacé : ACL et contexte SELinux.
func sameOwner(st os.FileInfo, path string) func(*os.File) error {
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	attrs := map[string][]byte{}
	for _, name := range []string{"security.selinux", "system.posix_acl_access"} {
		b := make([]byte, 4096)
		if n, err := syscall.Getxattr(path, name, b); err == nil {
			attrs[name] = b[:n]
		}
	}
	return func(f *os.File) error {
		if err := f.Chown(int(s.Uid), int(s.Gid)); err != nil {
			return err
		}
		for name, v := range attrs {
			// Par le fichier ouvert : son nom peut avoir changé dans un dossier partagé avec un conteneur.
			if err := syscall.Setxattr(fmt.Sprintf("/proc/self/fd/%d", f.Fd()), name, v, 0); err != nil {
				return fmt.Errorf("attribut %s de %s : %w", name, path, err)
			}
		}
		return nil
	}
}

func ownerFunc(owner, group string) (func(*os.File) error, error) {
	if owner == "" && group == "" {
		return nil, nil
	}
	uid, gid := -1, -1
	if owner != "" {
		u, err := user.Lookup(owner)
		if err != nil {
			return nil, fmt.Errorf("compte %q introuvable", owner)
		}
		uid, _ = strconv.Atoi(u.Uid)
	}
	if group != "" {
		g, err := user.LookupGroup(group)
		if err != nil {
			return nil, fmt.Errorf("groupe %q introuvable", group)
		}
		gid, _ = strconv.Atoi(g.Gid)
	}
	return func(f *os.File) error { return f.Chown(uid, gid) }, nil
}

func builtinHook(kind string) (Hook, error) {
	_, err := os.Stat("/run/systemd/system")
	systemd := err == nil
	switch kind {
	case "nginx":
		bin := first("nginx", "/usr/sbin/nginx")
		if bin == "" {
			return Hook{}, errors.New("nginx introuvable sur ce serveur")
		}
		h := Hook{Test: []string{bin, "-t"}, Reload: []string{bin, "-s", "reload"}}
		if systemd {
			h.Reload = []string{"systemctl", "reload", "nginx"}
		}
		return h, nil
	case "apache":
		bin := first("apachectl", "/usr/sbin/apachectl", "apache2ctl")
		if bin == "" {
			return Hook{}, errors.New("Apache introuvable sur ce serveur")
		}
		return Hook{Test: []string{bin, "configtest"}, Reload: []string{bin, "graceful"}}, nil
	case "haproxy":
		bin := first("haproxy", "/usr/sbin/haproxy")
		if bin == "" {
			return Hook{}, errors.New("HAProxy introuvable sur ce serveur")
		}
		if !systemd {
			return Hook{}, errors.New("HAProxy sans systemd : définissez une action dans agent.json")
		}
		return Hook{Test: []string{bin, "-c", "-f", "/etc/haproxy/haproxy.cfg"}, Reload: []string{"systemctl", "reload", "haproxy"}}, nil
	}
	return Hook{}, fmt.Errorf("type %q inconnu", kind)
}

func (c *Config) applyWindows(context.Context, proto.Deployment, *proto.Bundle, *pki.Material) (string, error) {
	return "", errors.New("ce type d'installation n'existe que sous Windows")
}
