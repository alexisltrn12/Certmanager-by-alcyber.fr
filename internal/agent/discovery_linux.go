package agent

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func discoverPaths() []string {
	return []string{"/etc/letsencrypt/live", "/etc/ssl", "/etc/pki/tls", "/etc/nginx", "/etc/apache2", "/etc/httpd", "/etc/haproxy",
		"/etc/tomcat", "/etc/postfix", "/etc/dovecot", "/etc/ldap", "/usr/local/etc"}
}

func localServices(_ context.Context, _ *findings) ([]listener, error) {
	var out []listener
	ok := false
	procs := socketOwners()
	for _, file := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		if b, err := os.ReadFile(file); err == nil {
			ok = true
			out = append(out, parseProcNet(string(b), procs)...)
		}
	}
	if !ok {
		return nil, errors.New("Ports ouverts illisibles : seuls les fichiers ont été analysés.")
	}
	return uniqueListeners(out), nil
}

func parseProcNet(text string, procs map[string]string) (out []listener) {
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 10 || f[3] != "0A" { // 0A : en écoute
			continue
		}
		addr, port, _ := strings.Cut(f[1], ":")
		ip, err := hex.DecodeString(addr)
		n, err2 := strconv.ParseUint(port, 16, 16)
		if err != nil || err2 != nil || len(ip)%4 != 0 {
			continue
		}
		// Mots de 32 bits dans l'ordre de la machine (petit-boutiste sur amd64 et arm64).
		for i := 0; i < len(ip); i += 4 {
			ip[i], ip[i+1], ip[i+2], ip[i+3] = ip[i+3], ip[i+2], ip[i+1], ip[i]
		}
		out = append(out, newListener(net.IP(ip), strconv.FormatUint(n, 10), procs[f[9]]))
	}
	return
}

// socketOwners associe chaque socket au nom du programme qui l'a ouvert.
func socketOwners() map[string]string {
	out := map[string]string{}
	fds, _ := filepath.Glob("/proc/[0-9]*/fd/*")
	for _, fd := range fds {
		t, err := os.Readlink(fd)
		if err != nil || !strings.HasPrefix(t, "socket:[") {
			continue
		}
		inode := strings.TrimSuffix(strings.TrimPrefix(t, "socket:["), "]")
		if out[inode] == "" {
			b, _ := os.ReadFile(filepath.Join(filepath.Dir(filepath.Dir(fd)), "comm"))
			out[inode] = strings.TrimSpace(string(b))
		}
	}
	return out
}
