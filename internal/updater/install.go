//go:build linux

package updater

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"certmanager/internal/proto"
	"certmanager/internal/service"
)

const (
	ConfigPath   = "/etc/certupdater.json"
	imageSource  = "https://github.com/alexisltrn12/Certmanager-by-alcyber.fr"
	stateDir     = "/var/lib/certupdater"
	serverConfig = "/etc/certmanager/server.json"
	releases     = "https://github.com/alexisltrn12/Certmanager-by-alcyber.fr/releases/download"
)

// settle : une version qui répond puis s'arrête aussitôt n'est pas gardée.
var settle = 10 * time.Second

var errNoServer = errors.New("aucun serveur Certmanager en service sur cette machine : démarrez-le d'abord")

// Config appartient à root. Rien n'y vient de certserver, dont server.json pourrait être modifié par un pirate.
type Config struct {
	DataDir  string   `json:"data_dir"`
	Releases string   `json:"releases"`
	Image    string   `json:"image"`
	Compose  *compose `json:"compose,omitempty"`
	Unit     *unit    `json:"unit,omitempty"`

	preparing string
}

func Service() service.Service {
	return service.Service{Name: "certupdater", Description: "Certmanager - mise à jour du serveur central", Args: []string{"run"}}
}

func Load() (*Updater, error) {
	b, err := os.ReadFile(ConfigPath)
	if err != nil {
		return nil, fmt.Errorf("lancez d'abord « certupdater install » : %w", err)
	}
	c := &Config{}
	if err := json.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("%s : %w", ConfigPath, err)
	}
	u := &Updater{dir: stateDir, data: c.DataDir, bin: Service().Bin()}
	switch {
	case c.Compose != nil:
		c.Compose.conf, u.t = c, c.Compose
	case c.Unit != nil:
		c.Unit.conf, u.t = c, c.Unit
	default:
		return nil, fmt.Errorf("%s est incomplet : relancez « certupdater install »", ConfigPath)
	}
	return u, u.load()
}

// Install relève la façon dont certserver est installé, puis démarre le service.
func Install(ctx context.Context, container string) error {
	if os.Geteuid() != 0 {
		return errors.New("lancez cette commande avec sudo, ou connecté en root")
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return errors.New("cette machine n'utilise pas systemd : continuez à mettre Certmanager à jour à la main")
	}
	c := &Config{Releases: releases, Image: imageRepo}
	var old Config
	// Une réinstallation garde l'adresse des versions, si elle a été changée pour un miroir.
	if b, err := os.ReadFile(ConfigPath); err == nil {
		if json.Unmarshal(b, &old) == nil && old.Releases != "" && old.Image != "" {
			c.Releases, c.Image = old.Releases, old.Image
		}
	}
	_, err := run(ctx, "systemctl", "is-active", "--quiet", unitName)
	if direct := err == nil && container == ""; direct {
		err = findUnit(c)
	} else {
		err = findCompose(ctx, c, container)
	}
	if err != nil {
		return err
	}
	var t target = c.Unit
	if c.Compose != nil {
		t = c.Compose
	}
	if c.Unit != nil {
		c.Unit.conf = c
	}
	if err := t.check(ctx); err != nil {
		return err
	}
	if _, err := t.version(ctx); err != nil {
		return fmt.Errorf("Certmanager doit d'abord être mis à jour à la main en version 1.22.0 ou plus récente : %w", err)
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(stateDir, 0o700); err != nil {
		return err
	}
	u := &Updater{dir: stateDir}
	if err := u.load(); err != nil {
		return err
	}
	if u.st.Phase == phaseTrial {
		return errors.New("une mise à jour est en cours : attendez qu'elle se termine, puis recommencez")
	}
	if old.DataDir != c.DataDir { // autre installation : l'ancienne copie ne la concerne pas
		if err := errors.Join(os.RemoveAll(u.copyPath()), os.RemoveAll(u.statePath())); err != nil {
			return err
		}
	}
	if err := writeJSON(ConfigPath, c); err != nil {
		return err
	}
	if err := Service().Install(); err != nil {
		return err
	}
	fmt.Println("C'est prêt : les prochaines versions de Certmanager s'installeront depuis son interface.")
	return nil
}

// findCompose relève l'installation à partir du conteneur en service.
func findCompose(ctx context.Context, conf *Config, id string) error {
	if id == "" {
		out, err := run(ctx, "docker", "ps", "--quiet", "--filter", "label=org.opencontainers.image.source="+imageSource)
		if err != nil {
			return err
		}
		ids := strings.Fields(out)
		if len(ids) == 0 {
			return errNoServer
		}
		if len(ids) > 1 {
			return fmt.Errorf("plusieurs conteneurs Certmanager fonctionnent (%s) : choisissez avec --container", strings.Join(ids, ", "))
		}
		id = ids[0]
	}
	x, err := inspect(ctx, id)
	if err != nil {
		return err
	}
	l := func(k string) string { return x.Config.Labels["com.docker.compose."+k] }
	list := func(k string) []string {
		return slices.DeleteFunc(strings.Split(l(k), ","), func(s string) bool { return s == "" })
	}
	c := &compose{Project: l("project"), Service: l("service"), Dir: l("project.working_dir"), Files: list("project.config_files"),
		EnvFiles: list("project.environment_file"), conf: conf}
	if c.Project == "" || c.Service == "" || c.Dir == "" || len(c.Files) == 0 {
		return errors.New("ce conteneur n'a pas été lancé avec Docker Compose : suivez « Installer le serveur avec Docker » dans la documentation")
	}
	for _, f := range append([]string{c.Dir}, append(c.Files, c.EnvFiles...)...) {
		if _, err := os.Stat(f); err != nil || !filepath.IsAbs(f) {
			return fmt.Errorf("%s est introuvable sur cette machine", f)
		}
	}
	if conf.DataDir = x.dataDir(); conf.DataDir == "" {
		return errors.New("le dossier /data du conteneur n'est pas enregistré sur la machine : ajoutez-le dans « volumes »")
	}
	conf.Compose = c
	return nil
}

func findUnit(c *Config) error {
	b, err := os.ReadFile(serverConfig)
	if err != nil {
		return err
	}
	in := struct {
		Listen  string `json:"listen"`
		DataDir string `json:"data_dir"`
	}{":8443", "data"}
	if err := json.Unmarshal(b, &in); err != nil {
		return fmt.Errorf("%s : %w", serverConfig, err)
	}
	if !filepath.IsAbs(in.DataDir) {
		in.DataDir = filepath.Join(filepath.Dir(serverConfig), in.DataDir)
	}
	if _, err := os.Stat(filepath.Join(in.DataDir, "certmanager.db")); err != nil {
		return fmt.Errorf("données de Certmanager introuvables : %w", err)
	}
	c.DataDir = in.DataDir
	c.Unit = &unit{Bin: service.Service{Name: unitName}.Bin(), Listen: in.Listen}
	return nil
}

func Uninstall() error {
	if err := Service().Uninstall(); err != nil {
		return err
	}
	if u, err := Load(); err == nil { // elle ne serait plus à jour
		if root, err := os.OpenRoot(u.data); err == nil {
			root.Remove(proto.ComposeFile)
			root.Close()
		}
	}
	return errors.Join(os.RemoveAll(stateDir), os.Remove(ConfigPath), os.Remove(Service().Bin()))
}

// fetch télécharge un fichier publié avec une version.
func (c *Config) fetch(ctx context.Context, version, name string, limit int64) ([]byte, error) {
	c.preparing = version
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", c.Releases+"/v"+version+"/"+name, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("téléchargement impossible : %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("la version %s n'est pas encore prête : réessayez dans quelques minutes", version)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("téléchargement impossible : %w", errors.New(resp.Status))
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = errors.New("fichier trop gros")
	}
	if err != nil {
		return nil, fmt.Errorf("téléchargement impossible : %w", err)
	}
	return b, nil
}
