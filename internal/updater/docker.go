//go:build linux

package updater

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"certmanager/internal/signing"
)

const (
	imageRepo = "ghcr.io/alexisltrn12/certmanager"
	oldTag    = ":avant-mise-a-jour"
	startWait = 3 * time.Minute
)

// compose est une installation avec Docker Compose. Ces valeurs viennent de Docker, relevées à l'installation de certupdater.
type compose struct {
	Project  string   `json:"project"`
	Service  string   `json:"service"`
	Dir      string   `json:"dir"`
	Files    []string `json:"files"`
	EnvFiles []string `json:"env_files"`

	conf  *Config
	fresh string // image vérifiée par prepare

	seen, shareErr string // dernier état copié pour la sauvegarde, et dernière erreur
}

func (c *compose) cmd(ctx context.Context, args ...string) (string, error) {
	base := []string{"compose", "--progress", "quiet", "--project-name", c.Project, "--project-directory", c.Dir}
	for _, f := range c.Files {
		base = append(base, "--file", f)
	}
	for _, f := range c.EnvFiles {
		base = append(base, "--env-file", f)
	}
	return run(ctx, "docker", append(base, args...)...)
}

func (c *compose) container(ctx context.Context) (string, error) {
	out, err := c.cmd(ctx, "ps", "--all", "--quiet", c.Service)
	if err != nil {
		return "", err
	}
	ids := strings.Fields(out)
	if len(ids) != 1 {
		return "", errors.New("le conteneur de Certmanager est introuvable : lancez « docker compose up -d » dans son dossier")
	}
	return ids[0], nil
}

type dockerContainer struct {
	Image  string
	Config struct{ Labels map[string]string }
	Mounts []struct{ Source, Destination string }
	State  struct {
		Running bool
		Health  *struct{ Status string }
	}
	RestartCount int
}

func inspect(ctx context.Context, id string) (*dockerContainer, error) {
	out, err := run(ctx, "docker", "container", "inspect", id)
	if err != nil {
		return nil, err
	}
	var l []dockerContainer
	if err := json.Unmarshal([]byte(out), &l); err != nil || len(l) != 1 {
		return nil, errors.New("réponse de Docker illisible")
	}
	return &l[0], nil
}

// dataDir est l'emplacement, sur la machine, du dossier /data du conteneur.
func (x *dockerContainer) dataDir() string {
	for _, m := range x.Mounts {
		if m.Destination == "/data" {
			return m.Source
		}
	}
	return ""
}

func (c *compose) check(ctx context.Context) error {
	out, err := c.cmd(ctx, "config", "--images", c.Service)
	if err != nil {
		return err
	}
	if out != c.conf.Image && out != c.conf.Image+":latest" {
		return fmt.Errorf("compose.yaml utilise l'image %s : remplacez-la par %s, puis lancez « docker compose up -d »", out, c.conf.Image+":latest")
	}
	id, err := c.container(ctx)
	if err != nil {
		return err
	}
	x, err := inspect(ctx, id)
	if err != nil {
		return err
	}
	if x.dataDir() != c.conf.DataDir {
		return errors.New("le dossier de données a changé : relancez l'installation de certupdater sur la machine")
	}
	return nil
}

func (c *compose) version(ctx context.Context) (string, error) {
	id, err := c.container(ctx)
	if err != nil {
		return "", err
	}
	x, err := inspect(ctx, id)
	if err != nil {
		return "", err
	}
	return imageRun(ctx, x.Image, "certserver", "version")
}

// imageRun lance un programme de l'image, seul et sans réseau. Le conteneur en service n'est pas interrogé : il pourrait mentir.
func imageRun(ctx context.Context, image, program string, args ...string) (string, error) {
	return run(ctx, "docker", append([]string{"run", "--rm", "--pull", "never", "--network", "none", "--read-only", "--cap-drop", "ALL",
		"--security-opt", "no-new-privileges", "--entrypoint", program, image}, args...)...)
}

// imageInfo est publié avec chaque version. La signature porte sur l'empreinte : l'image entière est donc vérifiée.
type imageInfo struct {
	Digest    string `json:"digest"`
	Signature string `json:"signature"`
}

func (c *compose) prepare(ctx context.Context, version string) error {
	b, err := c.conf.fetch(ctx, version, "certmanager-image.json", 64<<10)
	if err != nil {
		return err
	}
	var in imageInfo
	if err := json.Unmarshal(b, &in); err != nil {
		return errors.New("signature de l'image illisible")
	}
	sum, ok := strings.CutPrefix(in.Digest, "sha256:")
	if !ok || !signing.Verify(version, signing.DockerImage, sum, in.Signature) {
		return errors.New("signature refusée : ce n'est pas une version officielle")
	}
	ref := c.conf.Image + "@" + in.Digest
	if _, err := run(ctx, "docker", "pull", "--quiet", ref); err != nil {
		return fmt.Errorf("téléchargement impossible : %w", err)
	}
	out, err := imageRun(ctx, ref, "certserver", "version")
	if err == nil && out != version {
		err = fmt.Errorf("version inattendue : %s", out)
	}
	if err != nil {
		return fmt.Errorf("la nouvelle version ne fonctionne pas sur cette machine : %w", err)
	}
	// L'image en service garde un nom : ni Docker ni un nettoyage ne l'effacera, et elle servira au retour.
	id, err := c.container(ctx)
	if err != nil {
		return err
	}
	x, err := inspect(ctx, id)
	if err != nil {
		return err
	}
	if _, err := run(ctx, "docker", "tag", x.Image, c.conf.Image+oldTag); err != nil {
		return err
	}
	c.fresh = ref
	return nil
}

func (c *compose) stop(ctx context.Context) error {
	_, err := c.cmd(ctx, "stop", "--timeout", "30", c.Service)
	return err
}

// compose.yaml n'est jamais modifié : c'est l'image désignée par « latest » sur cette machine qui change.
func (c *compose) activate(ctx context.Context) error {
	_, err := run(ctx, "docker", "tag", c.fresh, c.conf.Image+":latest")
	return err
}

func (c *compose) revert(ctx context.Context) error {
	_, err := run(ctx, "docker", "tag", c.conf.Image+oldTag, c.conf.Image+":latest")
	return err
}

func (c *compose) start(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, startWait+time.Minute)
	defer cancel()
	_, err := c.cmd(ctx, "up", "--detach", "--no-deps", "--no-build", "--pull", "never", "--wait", "--wait-timeout", fmt.Sprint(int(startWait.Seconds())), c.Service)
	if err != nil {
		return c.withLogs(ctx, err)
	}
	time.Sleep(settle)
	id, err := c.container(ctx)
	if err != nil {
		return err
	}
	x, err := inspect(ctx, id)
	if err != nil {
		return err
	}
	if !x.State.Running || x.RestartCount > 0 || x.State.Health != nil && x.State.Health.Status != "healthy" {
		return c.withLogs(ctx, errors.New("elle s'arrête après son démarrage"))
	}
	return nil
}

func (c *compose) withLogs(ctx context.Context, err error) error {
	id, e := c.container(ctx)
	if e != nil {
		return err
	}
	out, e := run(ctx, "sh", "-c", `docker logs --tail 1 "$1" 2>&1`, "sh", id)
	if e != nil || out == "" {
		return err
	}
	return fmt.Errorf("%w\n%s", err, out)
}

func (c *compose) forget(ctx context.Context) {
	c.drop(ctx, c.fresh) // image d'un essai qui a échoué
	c.fresh = ""
	c.drop(ctx, c.conf.Image+oldTag) // absente la première fois
}

// drop efface une image qui n'est plus celle en service, pour ne pas remplir le disque. Les noms donnés par l'utilisateur restent.
func (c *compose) drop(ctx context.Context, ref string) {
	if ref == "" {
		return
	}
	const format = "{{.Id}} {{join .RepoDigests \" \"}}"
	old, err := run(ctx, "docker", "image", "inspect", "--format", format, ref)
	if err != nil {
		return
	}
	used, err := run(ctx, "docker", "image", "inspect", "--format", format, c.conf.Image+":latest")
	if err != nil {
		return
	}
	run(ctx, "docker", "image", "rm", ref)
	f := strings.Fields(old)
	if f[0] == strings.Fields(used)[0] {
		return
	}
	for _, d := range f[1:] {
		if d != ref {
			run(ctx, "docker", "image", "rm", d)
		}
	}
}

func (c *compose) self(ctx context.Context, dest string) error {
	id, err := run(ctx, "docker", "create", "--pull", "never", c.conf.Image+":latest")
	if err != nil {
		return err
	}
	defer run(ctx, "docker", "rm", id)
	if _, err := run(ctx, "docker", "cp", id+":/usr/local/bin/certupdater", dest); err != nil {
		return err
	}
	return errors.Join(os.Chown(dest, 0, 0), os.Chmod(dest, 0o755))
}
