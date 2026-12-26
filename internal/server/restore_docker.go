package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Restauration en une commande : install.sh lance ce programme dans un conteneur sans réseau, puis démarre ce qu'il a écrit.

const (
	trialEnv       = "CERTMANAGER_TRIAL"
	dockerData     = "/data"
	dockerUser     = 10001
	composeDefault = "compose.yaml"
	composeRestore = "compose.restauration.yaml"
)

// trialAllowed : consulter, se connecter et exporter une clé, pour vérifier que la sauvegarde est bonne.
func trialAllowed(a action) bool {
	return a.min == roleNone || strings.HasPrefix(a.pattern, "GET ") || a.pattern == "POST /api/certs/{id}/export"
}

// DockerRestore décrit une restauration dans un dossier d'installation Docker.
type DockerRestore struct {
	Dir     string
	Compose string // compose.yaml fourni avec l'image, pour les sauvegardes d'avant la 1.24
	Trial   bool
}

type bindMount struct{ source, target string }

// RestoreDocker écrit dans Dir les données et les fichiers Compose, prêts à démarrer.
func RestoreDocker(w io.Writer, r io.Reader, key string, o DockerRestore) error {
	c, err := unpackBackup(r, key, o.Dir, "data", func(c *backupContent, tmp string) error {
		native, err := c.fromNative(o.Trial)
		if err != nil {
			return err
		}
		if native != nil && !o.Trial {
			if err := native.open(w, filepath.Join(tmp, "data")); err != nil {
				return err
			}
			if err := native.write(tmp); err != nil {
				return err
			}
			return giveToContainer(tmp, "data", "server.json")
		}
		mounts, err := c.placeConfig(tmp)
		if err != nil {
			return err
		}
		if o.Trial {
			err = c.writeTrial(tmp, mounts)
		} else {
			err = c.writeCompose(tmp, o.Compose, mounts)
		}
		if err != nil {
			return err
		}
		return giveToContainer(tmp, "data", "config") // lus par le compte du conteneur
	})
	if err != nil {
		return err
	}
	c.describe(w)
	if !o.Trial {
		for _, h := range c.Hooks {
			fmt.Fprintf(w, "Script externe, NON sauvegardé, à réinstaller : %s\n", strings.Join(h, " "))
		}
	}
	return nil
}

func (c *backupContent) serverJSON() (conf struct {
	DataDir   string   `json:"data_dir"`
	Hostnames []string `json:"hostnames"`
}, err error) {
	err = json.Unmarshal(c.small["config/server.json"], &conf)
	return conf, err
}

// fromNative adapte à Docker la sauvegarde d'un serveur installé sans lui, possible jusqu'à la 1.24. nil si elle vient de Docker.
func (c *backupContent) fromNative(trial bool) (*nativePlan, error) {
	conf, err := c.serverJSON()
	if err != nil {
		return nil, errDamaged(fmt.Errorf("server.json : %w", err))
	}
	if path.Clean(conf.DataDir) == dockerData {
		return nil, nil
	}
	p, err := planNative(c.small["config/server.json"])
	if err != nil {
		return nil, fmt.Errorf("cette sauvegarde vient d'un Certmanager installé sans Docker : %w. Rien n'a été restauré", err)
	}
	list, err := c.variables()
	if err != nil {
		return nil, err
	}
	for _, v := range list {
		p.setVar(v[0], v[1])
	}
	if trial { // seul le port de l'interface sert
		var m map[string]any
		if err := json.Unmarshal(p.conf, &m); err != nil {
			return nil, err
		}
		m["listen"] = ":8443"
		delete(m, "web_listen")
		if p.conf, err = json.Marshal(m); err != nil {
			return nil, err
		}
	}
	c.small["config/server.json"] = p.conf
	return p, nil
}

// placeConfig écrit server.json et les autres fichiers de réglage, et dit où le conteneur les attend.
func (c *backupContent) placeConfig(tmp string) ([]bindMount, error) {
	var out []bindMount
	for _, f := range c.Files {
		if !strings.HasPrefix(f.Name, "config/") || strings.HasPrefix(f.Name, backupCompose) || f.Origin == "" {
			continue
		}
		if f.Name == "config/server.json" && c.Service == "" && onlyDefaults(c.small[f.Name]) { // celui de l'image suffit
			continue
		}
		name := path.Base(f.Name)
		if err := writeNew(filepath.Join(tmp, "config", name), c.small[f.Name]); err != nil {
			return nil, err
		}
		out = append(out, bindMount{"./config/" + name, f.Origin})
	}
	return out, nil
}

func onlyDefaults(b []byte) bool {
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return false
	}
	for k, v := range m {
		if k != "data_dir" && (k != "listen" || v != ":8443") {
			return false
		}
	}
	return true
}

// variables renvoie les variables d'environnement du serveur sauvegardé, dans l'ordre du fichier.
func (c *backupContent) variables() ([][2]string, error) {
	var out [][2]string
	host := false
	for l := range strings.Lines(string(c.small["config/variables.env"])) {
		if k, v, ok := strings.Cut(strings.TrimRight(l, "\n"), "="); ok {
			out = append(out, [2]string{k, v})
			host = host || k == "CERTMANAGER_HOSTNAMES"
		}
	}
	if !host { // compose.yaml l'exige
		conf, err := c.serverJSON()
		if err != nil {
			return nil, err
		}
		out = append(out, [2]string{"CERTMANAGER_HOSTNAMES", strings.Join(conf.Hostnames, ",")})
	}
	return out, nil
}

// yaml écrit une chaîne sans surprise : du JSON est du YAML, et « $$ » empêche Compose d'y chercher une variable.
func yaml(s string) string {
	b, _ := json.Marshal(strings.ReplaceAll(s, "$", "$$"))
	return string(b)
}

// dotenv écrit une valeur pour le fichier .env de Docker Compose.
func dotenv(s string) string {
	if regexp.MustCompile(`^[A-Za-z0-9_.,:/@+-]*$`).MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `\'`) + "'"
}

// writeCompose remet les fichiers Compose d'origine, sans les modifier. Un fichier de plus indique où sont les données restaurées.
func (c *backupContent) writeCompose(tmp, fallback string, mounts []bindMount) error {
	service := c.Service
	var names []string
	var env, vars strings.Builder
	for _, f := range c.Files {
		if !strings.HasPrefix(f.Name, backupCompose) {
			continue
		}
		name := path.Base(f.Name)
		switch name {
		case ".env":
			for l := range strings.Lines(string(c.small[f.Name])) {
				if !strings.HasPrefix(strings.TrimSpace(l), "COMPOSE_FILE=") {
					env.WriteString(l)
				}
			}
			if s := env.String(); s != "" && !strings.HasSuffix(s, "\n") {
				env.WriteByte('\n')
			}
		case composeRestore: // écrit par une restauration précédente
		default:
			names = append(names, name)
			if err := writeNew(filepath.Join(tmp, name), c.small[f.Name]); err != nil {
				return err
			}
		}
	}
	if len(names) == 0 || service == "" {
		service, names = "certmanager", []string{composeDefault}
		b, err := os.ReadFile(fallback)
		if err != nil {
			return err
		}
		if err := writeNew(filepath.Join(tmp, composeDefault), b); err != nil {
			return err
		}
		list, err := c.variables()
		if err != nil {
			return err
		}
		for _, v := range list {
			fmt.Fprintf(&env, "%s=%s\n", v[0], dotenv(v[1]))
			if v[0] != "CERTMANAGER_HOSTNAMES" && v[0] != "TZ" { // les deux que ce compose.yaml transmet déjà
				fmt.Fprintf(&vars, "      %s: ${%s}\n", v[0], v[0])
			}
		}
	}
	fmt.Fprintf(&env, "COMPOSE_FILE=%s\n", strings.Join(append(slices.Clone(names), composeRestore), ":"))

	var y strings.Builder
	fmt.Fprintf(&y, "# Écrit par la restauration. Complète %s : données et réglages repris de la sauvegarde.\nservices:\n  %s:\n", names[0], yaml(service))
	if vars.Len() > 0 {
		y.WriteString("    environment:\n" + vars.String())
	}
	y.WriteString("    volumes:\n      - ./data:" + dockerData + "\n")
	for _, m := range mounts {
		fmt.Fprintf(&y, "      - type: bind\n        source: %s\n        target: %s\n        read_only: true\n", yaml(m.source), yaml(m.target))
	}
	return errors.Join(writeNew(filepath.Join(tmp, composeRestore), []byte(y.String())), writeNew(filepath.Join(tmp, ".env"), []byte(env.String())))
}

// writeTrial décrit l'essai. Le serveur restauré n'est relié qu'à un réseau sans issue ; un second conteneur, qui ne voit
// aucune donnée, lui transmet les visites du navigateur. Les valeurs ${…} viennent d'install.sh.
func (c *backupContent) writeTrial(tmp string, mounts []bindMount) error {
	type m = map[string]any
	list, err := c.variables()
	if err != nil {
		return err
	}
	env := map[string]string{trialEnv: "true"}
	for _, v := range list {
		env[v[0]] = strings.ReplaceAll(v[1], "$", "$$")
	}
	volumes := []m{{"type": "bind", "source": "./data", "target": dockerData}}
	for _, x := range mounts {
		volumes = append(volumes, m{"type": "bind", "source": x.source, "target": strings.ReplaceAll(x.target, "$", "$$"), "read_only": true})
	}
	locked := func(x m) m {
		x["image"], x["pull_policy"] = "${CERTMANAGER_IMAGE}", "never"
		x["read_only"], x["cap_drop"], x["security_opt"] = true, []string{"ALL"}, []string{"no-new-privileges:true"}
		return x
	}
	b, err := json.MarshalIndent(m{
		"services": m{
			"certmanager": locked(m{"environment": env, "volumes": volumes, "tmpfs": []string{"/tmp"}, "networks": []string{"isole"}}),
			"acces": locked(m{"entrypoint": []string{"nc", "-lk", "-p", "8443", "-e", "nc", "certmanager", "8443"}, "networks": []string{"isole", "acces"},
				"ports": []string{"${CERTMANAGER_PORT}:8443"}, "healthcheck": m{"disable": true}}),
		},
		"networks": m{
			"isole": m{"internal": true, "driver_opts": m{"com.docker.network.bridge.gateway_mode_ipv4": "${CERTMANAGER_GATEWAY}"}},
			"acces": m{},
		},
	}, "", "  ")
	if err != nil {
		return err
	}
	return writeNew(filepath.Join(tmp, composeDefault), b)
}
