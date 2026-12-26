package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"certmanager/internal/proto"
)

// Jusqu'à la 1.24, le serveur s'installait aussi comme service systemd, sans Docker. Ce fichier adapte une telle installation,
// ou sa sauvegarde, à Docker : mêmes ports, mêmes réglages, même autorité pour les agents.

const nativeConfig = "/etc/certmanager/server.json"

type nativePlan struct {
	dataDir string // sur l'ancienne machine
	conf    []byte // server.json pour le conteneur
	host    bool   // réseau de la machine ; sinon, chaque port est publié
	ports   []string
	health  string // adresse à interroger, si ce n'est pas celle prévue par l'image
	vars    [][2]string
	folder  string // dossier de sauvegarde monté sur la machine
}

func loopback(host string) bool {
	ip := net.ParseIP(host)
	return strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback()
}

// planNative lit le server.json d'une installation sans Docker. Ce qui dépend de fichiers ou de programmes de la machine n'est
// pas deviné : mieux vaut ne rien changer que démarrer un serveur qui ne renouvelle plus.
func planNative(raw []byte) (*nativePlan, error) {
	c := Config{Listen: ":8443", DataDir: "data"}
	all := map[string]any{}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := errors.Join(json.Unmarshal(raw, &c), d.Decode(&all)); err != nil {
		return nil, fmt.Errorf("server.json : %w", err)
	}
	abs := func(p string) string {
		if !path.IsAbs(p) {
			p = path.Join(path.Dir(nativeConfig), p)
		}
		return path.Clean(p)
	}
	p := &nativePlan{dataDir: abs(c.DataDir)}
	var blocked []string
	block := func(key string, used bool) {
		if used && !slices.Contains(blocked, key) {
			blocked = append(blocked, key)
		}
	}
	block("tls_cert", c.TLSCert != "" || c.TLSKey != "")
	list, _ := all["issuers"].([]any)
	for i, is := range c.Issuers {
		block("dns_hook", len(is.DNSHook) > 0)
		block("command", len(is.Command) > 0)
		block("ca_file", is.CAFile != "")
		for key, v := range map[string]string{"ca_cert": is.CACert, "ca_key": is.CAKey} {
			if v == "" {
				continue
			}
			rel, ok := strings.CutPrefix(abs(v), p.dataDir+"/")
			block(key, !ok)
			if m, isMap := list[i].(map[string]any); ok && isMap {
				m[key] = path.Join(dockerData, rel)
			}
		}
	}

	type port struct{ key, host, number string }
	var ports []port
	low := false
	for _, x := range [][2]string{{"listen", c.Listen}, {"web_listen", c.WebListen}, {"http01_listen", c.HTTP01Listen}} {
		if x[1] == "" {
			continue
		}
		h, n, err := net.SplitHostPort(x[1])
		num, e := strconv.Atoi(n)
		if err != nil || e != nil {
			return nil, fmt.Errorf("server.json : « %s » illisible (%s)", x[0], x[1])
		}
		ports = append(ports, port{x[0], h, n})
		low = low || num < 1024
	}
	// Sur le réseau de la machine, tout reste identique, adresses des proxys comprises. Mais le conteneur n'y a pas le droit
	// d'ouvrir un port inférieur à 1024.
	p.host = !low
	at := net.JoinHostPort("127.0.0.1", ports[0].number)
	if p.host {
		if ip := net.ParseIP(ports[0].host); ip != nil && !ip.IsUnspecified() {
			at = net.JoinHostPort(ports[0].host, ports[0].number)
		}
	} else {
		for _, x := range ports {
			all[x.key] = ":" + x.number
			to := x.number + ":" + x.number
			if ip := net.ParseIP(x.host); x.host != "" && (ip == nil || !ip.IsUnspecified()) {
				to = net.JoinHostPort(x.host, x.number) + ":" + x.number
			}
			p.ports = append(p.ports, to)
		}
		block("trusted_proxies", slices.ContainsFunc(c.TrustedProxies, func(s string) bool {
			if x, err := netip.ParsePrefix(s); err == nil {
				return x.Addr().IsLoopback()
			}
			return loopback(s)
		}))
		block("smtp_host", loopback(c.Alerts.SMTPHost))
	}
	if at != "127.0.0.1:8443" {
		p.health = "https://" + at + "/"
	}
	if len(blocked) > 0 {
		return nil, fmt.Errorf("server.json contient des réglages à adapter à la main pour Docker : %s", strings.Join(blocked, ", "))
	}
	all["data_dir"] = dockerData
	b, err := json.MarshalIndent(all, "", "  ")
	if err != nil {
		return nil, err
	}
	p.conf = append(b, '\n')
	p.vars = [][2]string{{"CERTMANAGER_HOSTNAMES", strings.Join(c.Hostnames, ",")}}
	return p, nil
}

func (p *nativePlan) setVar(name, value string) {
	if i := slices.IndexFunc(p.vars, func(v [2]string) bool { return v[0] == name }); i >= 0 {
		p.vars[i][1] = value
	} else {
		p.vars = append(p.vars, [2]string{name, value})
	}
}

// open lit les données copiées, comme le fera le serveur, et reprend au passage celles d'avant la 1.8. Une erreur arrête tout
// avant le premier démarrage. Les réglages qui visent la machine elle-même demandent un geste : ils sont annoncés dans w.
func (p *nativePlan) open(w io.Writer, dir string) error {
	st, err := OpenStore(dir)
	if err != nil {
		return err
	}
	defer st.Close()
	db := st.View()
	if bad := db.badKeys(st); len(bad) > 0 {
		fmt.Fprintf(w, "ATTENTION, clé privée déjà illisible avant ce passage pour : %s\n", strings.Join(bad, ", "))
	}
	if b := db.Backup; b != nil && b.Kind == "folder" {
		p.folder = b.Dir
		fmt.Fprintf(w, "À FAIRE : donnez au compte 10001 le droit d'écrire dans %s, où vont vos sauvegardes.\n", b.Dir)
	}
	if !p.host && (db.Mail != nil && loopback(db.Mail.Host) || db.LDAP != nil && loopback(db.LDAP.Host)) {
		fmt.Fprintln(w, "À FAIRE : dans « Réglages », remplacez « localhost » par l'adresse IP de cette machine, pour l'e-mail ou l'annuaire.")
	}
	return nil
}

func (p *nativePlan) write(dir string) error {
	var y, env strings.Builder
	y.WriteString("# Écrit lors du passage à Docker, d'après l'ancien server.json.\nservices:\n  certmanager:\n" +
		"    image: ghcr.io/alexisltrn12/certmanager:latest\n    restart: unless-stopped\n    environment:\n")
	for _, v := range p.vars {
		fmt.Fprintf(&env, "%s=%s\n", v[0], dotenv(v[1]))
		fmt.Fprintf(&y, "      %s: ${%s}\n", v[0], v[0])
	}
	if p.host {
		y.WriteString("    # Le réseau de la machine : mêmes ports et mêmes adresses qu'avant.\n    network_mode: host\n")
	} else {
		y.WriteString("    ports:\n")
		for _, x := range p.ports {
			fmt.Fprintf(&y, "      - %s\n", yaml(x))
		}
	}
	fmt.Fprintf(&y, "    volumes:\n      - ./data:%s\n      - ./server.json:%s:ro\n", dockerData, nativeConfig)
	if p.folder != "" {
		fmt.Fprintf(&y, "      - type: bind\n        source: %s\n        target: %s\n        bind:\n          create_host_path: true\n", yaml(p.folder), yaml(p.folder))
	}
	if p.health != "" {
		fmt.Fprintf(&y, "    healthcheck:\n      test: [\"CMD\", \"wget\", \"-q\", \"--no-check-certificate\", \"-O\", \"/dev/null\", %s]\n", yaml(p.health))
	}
	y.WriteString("    read_only: true\n    tmpfs:\n      - /tmp\n    cap_drop: [ALL]\n    security_opt:\n      - no-new-privileges:true\n")
	return errors.Join(writeNew(filepath.Join(dir, "server.json"), p.conf), writeNew(filepath.Join(dir, ".env"), []byte(env.String())),
		writeNew(filepath.Join(dir, composeDefault), []byte(y.String())))
}

// NativeDataDir contrôle qu'une installation sans Docker peut passer à Docker, et renvoie son dossier de données.
func NativeDataDir(config string) (string, error) {
	raw, err := os.ReadFile(config)
	if err != nil {
		return "", err
	}
	p, err := planNative(raw)
	if err != nil {
		return "", err
	}
	return p.dataDir, nil
}

// MigrateNative prépare dans dir l'installation Docker qui remplace celle dont config et data sont une vue. L'ancien serveur
// doit être arrêté ; rien n'y est modifié.
func MigrateNative(w io.Writer, config, data, dir, tz string) error {
	raw, err := os.ReadFile(config)
	if err != nil {
		return err
	}
	p, err := planNative(raw)
	if err != nil {
		return err
	}
	if tz != "" {
		p.setVar("TZ", tz)
	}
	dest := filepath.Join(dir, "data")
	if err := copyTree(data, dest); err != nil {
		return err
	}
	if err := p.open(w, dest); err != nil {
		return err
	}
	if err := p.write(dir); err != nil {
		return err
	}
	return giveToContainer(dir, "data", "server.json")
}

func copyTree(from, to string) error {
	return filepath.WalkDir(from, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(from, p)
		if err != nil {
			return err
		}
		switch rel { // échanges avec l'ancien certupdater
		case "lost+found":
			return fs.SkipDir
		case proto.UpdateRequestFile, proto.UpdaterStatusFile, proto.ComposeFile:
			return nil
		}
		dest := filepath.Join(to, rel)
		if e.IsDir() {
			return os.MkdirAll(dest, 0o700)
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		if st, err := in.Stat(); err != nil || !st.Mode().IsRegular() {
			return errors.Join(err, fmt.Errorf("%s n'est pas un fichier ordinaire", rel))
		}
		out, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		_, err = io.Copy(out, in)
		return errors.Join(err, out.Sync(), out.Close())
	})
}

// giveToContainer donne des fichiers au compte du conteneur ; ceux qui n'existent pas sont ignorés.
func giveToContainer(dir string, names ...string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	for _, n := range names {
		if err := filepath.WalkDir(filepath.Join(dir, n), func(p string, _ fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			return os.Lchown(p, dockerUser, dockerUser)
		}); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}
