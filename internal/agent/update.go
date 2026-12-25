package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"certmanager/internal/proto"
	"certmanager/internal/signing"
)

// ErrRestart demande l'arrêt du programme : le gestionnaire de services le relance dans l'autre version.
var ErrRestart = errors.New("redémarrage pour changer de version")

const (
	maxAgentSize = 100 << 20
	maxStarts    = 3 // démarrages laissés à une nouvelle version pour joindre le serveur
)

var trialTime = 10 * time.Minute

// updateState suit une mise à jour, dans update.json. Il survit au changement de programme.
type updateState struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	Failed  bool   `json:"failed"` // sinon, la nouvelle version est à l'essai
	Starts  int    `json:"starts"`
	Message string `json:"message,omitempty"`
}

func updatePath(dir string) string { return filepath.Join(dir, "update.json") }

func readUpdate(dir string) *updateState {
	st := &updateState{}
	if b, err := os.ReadFile(updatePath(dir)); err != nil || json.Unmarshal(b, st) != nil {
		return nil
	}
	return st
}

// isSelf dit si le programme en cours est bien celui du service.
func isSelf(bin string) bool {
	self, err := os.Executable()
	if err != nil {
		return false
	}
	a, err := os.Stat(self)
	if err != nil {
		return false
	}
	b, err := os.Stat(bin)
	return err == nil && os.SameFile(a, b)
}

// Resume est appelé en premier par le service : une nouvelle version qui s'arrête sans cesse,
// même avant d'avoir lu sa configuration, laisse ainsi la place à l'ancienne.
func Resume(dir, bin string) error {
	st := readUpdate(dir)
	if st == nil || st.Failed || !isSelf(bin) {
		return nil
	}
	if st.Version != proto.AgentVersion {
		return failUpdate(dir, st, errors.New("mise à jour interrompue : l'ancienne version a été gardée"))
	}
	if st.Starts++; st.Starts > maxStarts {
		return rollback(dir, bin, st, errors.New("la nouvelle version ne démarre pas correctement : l'ancienne a été remise en place"))
	}
	log.Printf("Version %s à l'essai (démarrage %d sur %d)", st.Version, st.Starts, maxStarts)
	return saveJSON(updatePath(dir), st)
}

func failUpdate(dir string, st *updateState, reason error) error {
	log.Printf("Mise à jour en version %s : %v", st.Version, reason)
	st.Failed, st.Message = true, reason.Error()
	return saveJSON(updatePath(dir), st)
}

func rollback(dir, bin string, st *updateState, reason error) error {
	if err := restore(bin); err != nil {
		// L'ancienne version est perdue : mieux vaut continuer avec celle-ci que ne plus rien faire.
		return failUpdate(dir, st, fmt.Errorf("%w. ATTENTION, le retour à l'ancienne version a échoué : %v", reason, err))
	}
	return errors.Join(failUpdate(dir, st, reason), ErrRestart)
}

// confirmUpdate garde définitivement la nouvelle version, une fois le serveur joint.
func (c *Config) confirmUpdate() {
	st := readUpdate(c.dir)
	if st == nil || st.Failed || st.Version != proto.AgentVersion {
		return
	}
	if err := os.Remove(updatePath(c.dir)); err != nil {
		log.Printf("update.json : %v", err)
		return
	}
	os.Remove(oldPath(c.bin))
	log.Printf("Version %s confirmée", st.Version)
}

// trialOver revient à l'ancienne version si la nouvelle n'a pas joint le serveur à temps.
func (c *Config) trialOver(started time.Time) error {
	st := readUpdate(c.dir)
	if c.bin == "" || st == nil || st.Failed || st.Version != proto.AgentVersion || time.Since(started) < trialTime {
		return nil
	}
	return rollback(c.dir, c.bin, st, errors.New("la nouvelle version n'arrive pas à joindre le serveur : l'ancienne a été remise en place"))
}

// updateStatus annonce au serveur l'échec de la dernière mise à jour demandée.
func (c *Config) updateStatus() *proto.UpdateFailure {
	if st := readUpdate(c.dir); st != nil && st.Failed {
		return &proto.UpdateFailure{ID: st.ID, Message: st.Message}
	}
	return nil
}

// update installe la version proposée. Le serveur choisit le moment, jamais le contenu :
// seul un fichier signé par l'auteur du projet, et plus récent, est accepté.
func (c *Config) update(ctx context.Context, cli *http.Client, o *proto.Update) error {
	if o == nil || c.bin == "" {
		return nil
	}
	st := readUpdate(c.dir)
	if st != nil && st.ID == o.ID {
		return nil // déjà essayée : le serveur connaîtra l'échec au prochain passage
	}
	st = &updateState{ID: o.ID, Version: o.Version}
	log.Printf("Mise à jour en version %s demandée", o.Version)
	fresh, err := c.fetchUpdate(ctx, cli, o)
	if err != nil {
		os.Remove(fresh)
		if ctx.Err() != nil {
			return nil // arrêt du service : on recommencera
		}
		return failUpdate(c.dir, st, err)
	}
	if err := saveJSON(updatePath(c.dir), st); err != nil {
		os.Remove(fresh)
		return err
	}
	if err := swap(c.bin, fresh); err != nil {
		os.Remove(fresh)
		return failUpdate(c.dir, st, fmt.Errorf("écriture de %s : %w", c.bin, err))
	}
	log.Printf("Version %s en place, redémarrage", o.Version)
	return ErrRestart
}

// fetchUpdate télécharge la nouvelle version à côté de l'ancienne, la vérifie et l'essaie.
func (c *Config) fetchUpdate(ctx context.Context, cli *http.Client, o *proto.Update) (string, error) {
	fresh := sibling(c.bin, ".new")
	if !isSelf(c.bin) {
		return fresh, errors.New("cet agent n'est pas lancé comme service : mettez-le à jour à la main")
	}
	if !signing.Newer(o.Version, proto.AgentVersion) {
		return fresh, fmt.Errorf("la version %s n'est pas plus récente que la version %s", o.Version, proto.AgentVersion)
	}
	platform := runtime.GOOS + "-" + runtime.GOARCH
	if !signing.Verify(o.Version, platform, o.SHA256, o.Signature) {
		return fresh, errors.New("signature refusée : ce n'est pas une version officielle")
	}
	if err := c.download(ctx, cli, "/agent/v1/download/"+platform, fresh, o.SHA256); err != nil {
		return fresh, err
	}
	// Dernier contrôle avant le remplacement : ce programme démarre ici, lit la configuration et joint le serveur.
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	out, err := runFull(ctx, []string{fresh, "version"})
	if err == nil && out != o.Version {
		err = errors.New(tail(out))
	}
	if err == nil {
		_, err = run(ctx, []string{fresh, "check", "--dir", c.dir})
	}
	if err != nil {
		return fresh, fmt.Errorf("la nouvelle version ne fonctionne pas sur cette machine : %w", err)
	}
	return fresh, nil
}

func (c *Config) download(ctx context.Context, cli *http.Client, path, dest, sum string) error {
	req, err := http.NewRequestWithContext(ctx, "GET", c.Server+path, nil)
	if err != nil {
		return err
	}
	c.identify(req) // exigé par le port des machines extérieures
	slow := *cli
	slow.Timeout = 15 * time.Minute
	resp, err := slow.Do(req)
	if err != nil {
		return fmt.Errorf("téléchargement impossible : %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("téléchargement impossible : %w", errors.New(resp.Status))
	}
	os.Remove(dest)
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		return fmt.Errorf("écriture de %s : %w", dest, err)
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxAgentSize))
	if err == nil && runtime.GOOS != "windows" {
		err = f.Chmod(0o755) // le service a un umask strict
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("téléchargement impossible : %w", err)
	}
	if hex.EncodeToString(h.Sum(nil)) != sum {
		return errors.New("fichier reçu incomplet ou modifié")
	}
	return nil
}

// sibling nomme un fichier voisin du programme, en gardant .exe sous Windows.
func sibling(bin, suffix string) string {
	ext := ""
	if strings.HasSuffix(bin, ".exe") {
		ext = ".exe"
	}
	return strings.TrimSuffix(bin, ext) + suffix + ext
}

func oldPath(bin string) string { return sibling(bin, ".old") }

// swap met la nouvelle version en place et garde l'ancienne.
func swap(bin, fresh string) error {
	old := oldPath(bin)
	if err := os.Remove(old); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if runtime.GOOS != "windows" {
		// Le lien garde l'ancienne version ; le renommage ne laisse aucun instant sans programme.
		if err := os.Link(bin, old); err != nil {
			return err
		}
		return os.Rename(fresh, bin)
	}
	// Windows refuse d'écraser un programme en cours, mais accepte de le renommer.
	if err := os.Rename(bin, old); err != nil {
		return err
	}
	if err := os.Rename(fresh, bin); err != nil {
		return errors.Join(err, os.Rename(old, bin))
	}
	return nil
}

func restore(bin string) error {
	old := oldPath(bin)
	if _, err := os.Stat(old); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		bad := sibling(bin, ".bad")
		os.Remove(bad)
		if err := os.Rename(bin, bad); err != nil {
			return err
		}
		if err := os.Rename(old, bin); err != nil {
			return errors.Join(err, os.Rename(bad, bin))
		}
		return nil
	}
	return os.Rename(old, bin)
}

// Check vérifie que ce programme lit la configuration et joint le serveur, sans rien changer.
func (c *Config) Check(ctx context.Context) error {
	cli, err := c.httpClient()
	if err != nil {
		return err
	}
	return call(ctx, cli, c, "GET", "/agent/v1/check", nil, nil)
}
