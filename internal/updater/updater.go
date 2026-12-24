//go:build linux

// Package updater met à jour le serveur central à la demande de son interface.
//
// certserver garde les clés privées et répond sur le réseau : il n'a donc aucun droit sur Docker ni sur son propre programme.
// certupdater tourne à côté, sans ouvrir de port. Il lit les fichiers de certserver comme venant d'un inconnu : une demande ne
// peut choisir qu'un numéro de version, et seule une version plus récente, signée par l'auteur du projet, est installée.
package updater

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"certmanager/internal/proto"
	"certmanager/internal/signing"
)

const (
	pollEvery = 2 * time.Second
	seenEvery = time.Minute
	keepFor   = 7 * 24 * time.Hour // l'ancienne version et la copie des données
)

// ErrRestart : une nouvelle version de certupdater est en place, systemd la relance.
var ErrRestart = errors.New("redémarrage pour changer de version")

// target est la façon dont certserver est installé : Docker Compose ou service systemd.
type target interface {
	// check vérifie que l'installation est toujours celle qui a été enregistrée.
	check(ctx context.Context) error
	version(ctx context.Context) (string, error)
	// prepare télécharge et vérifie la nouvelle version, sans toucher à celle en service.
	prepare(ctx context.Context, version string) error
	stop(ctx context.Context) error
	activate(ctx context.Context) error
	// revert remet l'ancienne version ; sans effet si activate n'a pas eu lieu.
	revert(ctx context.Context) error
	// start démarre et attend que l'interface réponde de façon stable.
	start(ctx context.Context) error
	// forget efface l'ancienne version gardée.
	forget(ctx context.Context)
	// self écrit dans dest le certupdater de la version en service.
	self(ctx context.Context, dest string) error
}

const (
	phaseTrial = "trial" // en cours : à annuler si certupdater redémarre
	phaseKept  = "kept"  // réussie : l'ancienne version est encore là
)

type state struct {
	Status   proto.UpdaterStatus `json:"status"`
	Phase    string              `json:"phase"`
	Previous string              `json:"previous"` // ancienne version
	At       time.Time           `json:"at"`
}

type Updater struct {
	dir  string // réservé à root
	data string // dossier de données de certserver
	bin  string
	t    target
	st   state
}

// Dir est le dossier réservé à certupdater.
func (u *Updater) Dir() string { return u.dir }

func (u *Updater) statePath() string { return filepath.Join(u.dir, "state.json") }
func (u *Updater) copyPath() string  { return filepath.Join(u.dir, "donnees") }

func (u *Updater) load() error {
	b, err := os.ReadFile(u.statePath())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(b, &u.st)
}

func (u *Updater) save() error { return writeJSON(u.statePath(), u.st) }

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path+".tmp", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

// Run suit les demandes jusqu'à l'arrêt du service.
func (u *Updater) Run(ctx context.Context) error {
	if u.st.Phase == phaseTrial { // machine redémarrée au milieu d'une mise à jour
		u.rollback(ctx, errors.New("mise à jour interrompue par un arrêt de la machine ou du service"))
	}
	var seen time.Time
	for {
		if time.Since(seen) >= seenEvery {
			seen = time.Now()
			u.report()
			u.shareCompose(ctx)
			if u.st.Phase == phaseKept && time.Since(u.st.At) > keepFor {
				if err := u.forget(ctx); err != nil {
					log.Print(err)
				}
			}
		}
		if req := u.request(); req != nil && req.ID != u.st.Status.ID {
			if err := u.update(ctx, req); err != nil {
				return err
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(pollEvery):
		}
	}
}

// request lit la demande de certserver. Un lien, un tube ou un fichier trop gros est ignoré.
func (u *Updater) request() *proto.ServerUpdate {
	root, err := os.OpenRoot(u.data)
	if err != nil {
		return nil
	}
	defer root.Close()
	f, err := root.OpenFile(proto.UpdateRequestFile, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil
	}
	var r proto.ServerUpdate
	b, err := io.ReadAll(io.LimitReader(f, 4<<10))
	if err != nil || json.Unmarshal(b, &r) != nil || r.ID == "" || len(r.ID) > 100 {
		return nil
	}
	return &r
}

// report écrit l'état dans le dossier de certserver, sans suivre un lien qui en sortirait.
func (u *Updater) report() {
	u.st.Status.Seen = time.Now().UTC()
	if err := u.writeStatus(); err != nil && !errors.Is(err, fs.ErrNotExist) {
		log.Printf("%s : %v", proto.UpdaterStatusFile, err)
	}
}

func (u *Updater) writeStatus() error {
	b, err := json.Marshal(u.st.Status)
	if err != nil {
		return err
	}
	return u.writeData(proto.UpdaterStatusFile, b)
}

func (u *Updater) writeData(name string, b []byte) error {
	root, err := os.OpenRoot(u.data)
	if err != nil {
		return err
	}
	defer root.Close()
	dir, err := root.Stat(".")
	if err != nil {
		return err
	}
	tmp := ".tmp-" + name
	root.RemoveAll(tmp)
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if own, ok := dir.Sys().(*syscall.Stat_t); ok && os.Geteuid() == 0 {
		err = errors.Join(err, f.Chown(int(own.Uid), int(own.Gid)))
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return root.Rename(tmp, name)
}

func (u *Updater) step(s string) {
	log.Printf("Mise à jour en version %s : étape %s", u.st.Status.Version, s)
	u.st.Status.Step = s
	u.report()
}

func (u *Updater) finish(err error) {
	s := &u.st.Status
	s.Done, s.Failed, s.Message = true, err != nil, ""
	if err != nil {
		s.Message = err.Error()
		log.Printf("Mise à jour en version %s : %v", s.Version, err)
	}
	if err := u.save(); err != nil {
		log.Printf("state.json : %v", err)
	}
	u.report()
}

// update ne renvoie une erreur que pour redémarrer certupdater.
func (u *Updater) update(ctx context.Context, req *proto.ServerUpdate) error {
	u.st.Status = proto.UpdaterStatus{ID: req.ID, Version: req.Version}
	if !signing.Newer(req.Version, "0.0.0") { // le numéro sert ensuite à construire une adresse
		u.st.Status.Version = ""
		u.finish(errors.New("numéro de version illisible"))
		return nil
	}
	u.step("download")
	old, err := u.ready(ctx, req.Version)
	if err != nil {
		if ctx.Err() == nil { // sinon, on recommencera au prochain démarrage
			u.finish(err)
		}
		return nil
	}
	// À partir d'ici, un arrêt de certupdater ne doit rien laisser à moitié fait.
	ctx = context.WithoutCancel(ctx)
	if err := u.switchTo(ctx, old); err != nil {
		u.rollback(ctx, err)
		return nil
	}
	u.st.Phase, u.st.At = phaseKept, time.Now().UTC()
	u.finish(nil)
	log.Printf("Version %s en service", req.Version)
	return u.refresh(ctx)
}

// ready fait tout ce qui peut échouer avant d'arrêter certserver.
func (u *Updater) ready(ctx context.Context, version string) (string, error) {
	if err := u.t.check(ctx); err != nil {
		return "", err
	}
	old, err := u.t.version(ctx)
	if err != nil {
		return "", fmt.Errorf("version en service inconnue : %w", err)
	}
	if !signing.Newer(version, old) {
		return "", fmt.Errorf("la version %s n'est pas plus récente que la version %s", version, old)
	}
	if err := u.forget(ctx); err != nil { // ne garder qu'une ancienne version
		return "", err
	}
	if err := u.t.prepare(ctx, version); err != nil {
		return "", err
	}
	return old, u.room()
}

func (u *Updater) room() error {
	var size int64
	if err := filepath.WalkDir(u.data, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) { // fichier temporaire de certserver
				return nil
			}
			return err
		}
		if i, err := d.Info(); err == nil && i.Mode().IsRegular() {
			size += i.Size()
		}
		return nil
	}); err != nil {
		return err
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(u.dir, &st); err != nil {
		return err
	}
	if need := size + size/5 + 100<<20; int64(st.Bavail)*int64(st.Bsize) < need {
		return fmt.Errorf("place insuffisante sur la machine : %d Mo libres sont nécessaires pour copier les données", need>>20)
	}
	return nil
}

func (u *Updater) switchTo(ctx context.Context, old string) error {
	u.st.Phase, u.st.Previous = phaseTrial, old
	if err := u.save(); err != nil {
		return err
	}
	u.step("backup")
	if err := u.t.stop(ctx); err != nil {
		return err
	}
	if err := u.copyData(ctx); err != nil {
		return fmt.Errorf("copie des données impossible : %w", err)
	}
	u.step("start")
	if err := u.t.activate(ctx); err != nil {
		return err
	}
	if err := u.t.start(ctx); err != nil {
		return fmt.Errorf("la nouvelle version ne démarre pas correctement : %w", err)
	}
	return nil
}

// copyData est faite serveur arrêté. Le renommage final dit que la copie est complète.
func (u *Updater) copyData(ctx context.Context) error {
	tmp := u.copyPath() + ".tmp"
	if err := os.RemoveAll(tmp); err != nil {
		return err
	}
	if _, err := run(ctx, "cp", "-a", "--", u.data, tmp); err != nil {
		return err
	}
	if _, err := run(ctx, "sync", "-f", tmp); err != nil {
		return err
	}
	return os.Rename(tmp, u.copyPath())
}

// rollback remet l'ancienne version et ses données. Elle peut être reprise du début si elle est interrompue.
func (u *Updater) rollback(ctx context.Context, reason error) {
	ctx = context.WithoutCancel(ctx)
	u.step("rollback")
	if err := u.undo(ctx); err != nil {
		// La phase reste « trial » : un redémarrage de certupdater refait un essai, avec la même copie.
		u.finish(fmt.Errorf("%w. ATTENTION, le retour à l'ancienne version a échoué : %v", reason, err))
		return
	}
	os.RemoveAll(u.copyPath())
	u.t.forget(ctx)
	u.st.Phase = ""
	u.finish(fmt.Errorf("l'ancienne version et ses données sont de nouveau en service : %w", reason))
}

func (u *Updater) undo(ctx context.Context) error {
	if err := u.t.stop(ctx); err != nil {
		log.Printf("arrêt : %v", err)
	}
	if err := u.restoreData(ctx); err != nil {
		return err
	}
	if err := u.t.revert(ctx); err != nil {
		return err
	}
	return u.t.start(ctx)
}

func (u *Updater) restoreData(ctx context.Context) error {
	if _, err := os.Stat(u.copyPath()); err != nil {
		if errors.Is(err, fs.ErrNotExist) { // arrêtée avant la copie : les données n'ont pas changé
			return nil
		}
		return err
	}
	// Le dossier lui-même est gardé : Docker y est attaché.
	root, err := os.OpenRoot(u.data)
	if err != nil {
		return err
	}
	defer root.Close()
	list, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return err
	}
	for _, e := range list {
		if err := root.RemoveAll(e.Name()); err != nil {
			return err
		}
	}
	_, err = run(ctx, "cp", "-a", "--", u.copyPath()+"/.", u.data+"/")
	return err
}

// forget efface l'ancienne version et la copie des données, qui contient des clés.
func (u *Updater) forget(ctx context.Context) error {
	if u.st.Phase == phaseTrial {
		return errors.New("le retour à l'ancienne version n'est pas terminé : relancez le service certupdater")
	}
	if err := errors.Join(os.RemoveAll(u.copyPath()), os.RemoveAll(u.copyPath()+".tmp")); err != nil {
		return err
	}
	u.t.forget(ctx)
	u.st.Phase, u.st.Previous = "", ""
	return u.save()
}

// refresh met à jour certupdater lui-même. Un échec n'empêche rien : l'actuel continue.
func (u *Updater) refresh(ctx context.Context) error {
	fresh := u.bin + ".new"
	defer os.Remove(fresh)
	err := u.t.self(ctx, fresh)
	if err == nil {
		var out string
		if out, err = run(ctx, fresh, "version"); err == nil && out != u.st.Status.Version {
			err = fmt.Errorf("version inattendue : %s", out)
		}
	}
	if err == nil {
		err = os.Rename(fresh, u.bin)
	}
	if err != nil {
		log.Printf("certupdater garde sa version : %v", err)
		return nil
	}
	return ErrRestart
}

// GoBack revient à la version d'avant la dernière mise à jour réussie, avec ses données. Le service doit être arrêté.
func (u *Updater) GoBack(ctx context.Context) error {
	if u.st.Phase == "" {
		return errors.New("aucune ancienne version n'est gardée")
	}
	u.st.Phase, u.st.Status.Done = phaseTrial, false
	if err := u.save(); err != nil {
		return err
	}
	u.rollback(ctx, errors.New("retour demandé sur la machine"))
	if u.st.Phase != "" {
		return errors.New(u.st.Status.Message)
	}
	return nil
}

// run lance une commande et renvoie sa sortie ; en cas d'échec, la fin des messages est dans l'erreur.
func run(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		text := strings.TrimSpace(stderr.String())
		if r := []rune(text); len(r) > 600 {
			text = "…" + string(r[len(r)-600:])
		}
		return "", fmt.Errorf("%s : %w : %s", filepath.Base(name), err, text)
	}
	return strings.TrimSpace(string(out)), nil
}
