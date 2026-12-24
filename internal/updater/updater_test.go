//go:build linux

package updater

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"

	"certmanager/internal/proto"
	"certmanager/internal/signing"
)

// fake remplace Docker ou systemd et note l'ordre des étapes.
type fake struct {
	data, current, next, old string
	calls                    []string
	fail                     map[string]error
	breaks                   bool // la nouvelle version abîme les données avant de tomber
}

func (f *fake) do(name string) error {
	f.calls = append(f.calls, name)
	return f.fail[name]
}
func (f *fake) check(context.Context) error             { return f.do("check") }
func (f *fake) version(context.Context) (string, error) { return f.current, f.do("version") }
func (f *fake) prepare(_ context.Context, v string) error {
	f.next, f.old = v, f.current
	return f.do("prepare")
}
func (f *fake) stop(context.Context) error { return f.do("stop") }
func (f *fake) activate(context.Context) error {
	f.current = f.next
	return f.do("activate")
}
func (f *fake) revert(context.Context) error {
	if f.old != "" {
		f.current = f.old
	}
	return f.do("revert")
}
func (f *fake) start(context.Context) error {
	if f.breaks && f.current == f.next {
		os.WriteFile(filepath.Join(f.data, "master.key"), []byte("abîmée"), 0o600)
		os.WriteFile(filepath.Join(f.data, "en-trop"), nil, 0o600)
		f.do("start")
		return errors.New("panne")
	}
	return f.do("start")
}
func (f *fake) forget(context.Context)             { f.do("forget") }
func (f *fake) self(context.Context, string) error { return errors.New("sans objet") }

func newFake(t *testing.T) (*Updater, *fake) {
	f := &fake{data: t.TempDir(), current: "1.22.0", fail: map[string]error{}}
	os.WriteFile(filepath.Join(f.data, "master.key"), []byte("clé"), 0o600)
	return &Updater{dir: t.TempDir(), data: f.data, bin: filepath.Join(t.TempDir(), "certupdater"), t: f}, f
}

func (u *Updater) published(t *testing.T) proto.UpdaterStatus {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(u.data, proto.UpdaterStatusFile))
	var s proto.UpdaterStatus
	if err != nil || json.Unmarshal(b, &s) != nil {
		t.Fatal(err, string(b))
	}
	return s
}

func master(f *fake) string {
	b, _ := os.ReadFile(filepath.Join(f.data, "master.key"))
	return string(b)
}

func TestUpdate(t *testing.T) {
	ctx := context.Background()
	u, f := newFake(t)
	if err := u.update(ctx, &proto.ServerUpdate{ID: "a", Version: "1.23.0"}); err != nil {
		t.Fatal(err)
	}
	if want := []string{"check", "version", "forget", "prepare", "stop", "activate", "start"}; !slices.Equal(f.calls, want) {
		t.Error(f.calls)
	}
	if s := u.published(t); !s.Done || s.Failed || s.ID != "a" || f.current != "1.23.0" {
		t.Errorf("%+v", s)
	}
	if u.st.Phase != phaseKept || u.st.Previous != "1.22.0" {
		t.Errorf("%+v", u.st)
	}

	// Retour demandé plus tard : l'ancienne version et ses données.
	os.WriteFile(filepath.Join(f.data, "master.key"), []byte("changée"), 0o600)
	if err := u.GoBack(ctx); err != nil {
		t.Fatal(err)
	}
	if f.current != "1.22.0" || master(f) != "clé" || u.st.Phase != "" {
		t.Error(f.current, master(f), u.st)
	}
	if u.GoBack(ctx) == nil {
		t.Error("rien à quoi revenir")
	}
}

func TestUpdateRefused(t *testing.T) {
	for _, x := range []struct{ version, fail string }{
		{"1.22.0", ""}, {"1.21.0", ""}, {"1.23.0/../..", ""}, {"", ""}, {"1.23.0", "check"}, {"1.23.0", "version"}, {"1.23.0", "prepare"},
	} {
		u, f := newFake(t)
		f.fail[x.fail] = errors.New("non")
		u.update(context.Background(), &proto.ServerUpdate{ID: "a", Version: x.version})
		if s := u.published(t); !s.Done || !s.Failed || s.Message == "" || slices.Contains(f.calls, "stop") {
			t.Errorf("%v : %+v %v", x, s, f.calls)
		}
	}
}

func TestUpdateRollback(t *testing.T) {
	ctx := context.Background()
	u, f := newFake(t)
	f.breaks = true
	u.update(ctx, &proto.ServerUpdate{ID: "a", Version: "1.23.0"})
	if s := u.published(t); !s.Failed || f.current != "1.22.0" || master(f) != "clé" || u.st.Phase != "" {
		t.Errorf("%+v %s %s", s, f.current, master(f))
	}
	if _, err := os.Stat(filepath.Join(f.data, "en-trop")); err == nil {
		t.Error("fichier de la version en panne gardé")
	}
	if _, err := os.Stat(u.copyPath()); err == nil {
		t.Error("copie des clés gardée sans raison")
	}

	// Arrêt de la machine en plein essai : annulé au démarrage suivant, même si un premier retour échoue.
	u, f = newFake(t)
	f.next, f.old = "1.23.0", "1.22.0"
	u.st = state{Status: proto.UpdaterStatus{ID: "a", Version: "1.23.0"}, Phase: phaseTrial, Previous: "1.22.0"}
	if err := u.copyData(ctx); err != nil {
		t.Fatal(err)
	}
	f.current = "1.23.0"
	os.WriteFile(filepath.Join(f.data, "master.key"), []byte("abîmée"), 0o600)
	f.fail["start"] = errors.New("non")
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	u.Run(stopped)
	if u.st.Phase != phaseTrial {
		t.Error("retour raté oublié")
	}
	again := &Updater{dir: u.dir, data: u.data, bin: u.bin, t: f}
	if err := again.load(); err != nil {
		t.Fatal(err)
	}
	f.fail["start"] = nil
	again.Run(stopped)
	if s := again.published(t); again.st.Phase != "" || !s.Failed || f.current != "1.22.0" || master(f) != "clé" {
		t.Errorf("%+v %s", again.st, master(f))
	}
}

// Un serveur piraté contrôle son dossier : il ne doit ni faire écrire root ailleurs, ni bloquer certupdater.
func TestHostileFolder(t *testing.T) {
	u, f := newFake(t)
	outside := filepath.Join(t.TempDir(), "cible")
	os.WriteFile(outside, []byte(`{"id":"x","version":"9.0.0"}`), 0o600)
	req := filepath.Join(f.data, proto.UpdateRequestFile)
	for _, n := range []string{proto.UpdaterStatusFile, ".tmp-" + proto.UpdaterStatusFile, proto.UpdateRequestFile} {
		if err := os.Symlink(outside, filepath.Join(f.data, n)); err != nil {
			t.Fatal(err)
		}
	}
	if u.request() != nil {
		t.Error("lien suivi")
	}
	u.st.Status.ID = "a"
	u.report()
	if b, _ := os.ReadFile(outside); string(b) != `{"id":"x","version":"9.0.0"}` {
		t.Errorf("écrit hors du dossier : %s", b)
	}
	if u.published(t).ID != "a" {
		t.Error("état non écrit")
	}
	os.Remove(req)
	if err := syscall.Mkfifo(req, 0o600); err != nil {
		t.Fatal(err)
	}
	if u.request() != nil {
		t.Error("tube accepté")
	}
	os.Remove(req)
	os.WriteFile(req, []byte(`{"id":"b","version":"1.23.0"}`), 0o600)
	if r := u.request(); r == nil || r.ID != "b" {
		t.Error("demande normale refusée")
	}
}

func TestSignatures(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	defer func(k []ed25519.PublicKey) { signing.Keys = k }(signing.Keys)
	signing.Keys = []ed25519.PublicKey{pub}

	dir, body := "linux-"+runtime.GOARCH, []byte("programme")
	h := sha256.Sum256(body)
	sum := hex.EncodeToString(h[:])
	archive := func(sig string) []byte {
		var b bytes.Buffer
		z := zip.NewWriter(&b)
		for n, c := range map[string]string{"certserver": string(body), "certserver.sig": sig + "\n"} {
			w, _ := z.Create(dir + "/" + n)
			w.Write([]byte(c))
		}
		z.Close()
		return b.Bytes()
	}
	good := signing.Sign(key, "1.23.0", "certserver-"+dir, sum)
	if b, err := extract(archive(good), "1.23.0", "certserver"); err != nil || !bytes.Equal(b, body) {
		t.Error(err)
	}
	for name, a := range map[string][]byte{
		"autre clé":     archive(signing.Sign(other, "1.23.0", "certserver-"+dir, sum)),
		"autre version": archive(signing.Sign(key, "1.22.0", "certserver-"+dir, sum)),
		"agent":         archive(signing.Sign(key, "1.23.0", dir, sum)),
		"sans":          archive(""),
		"illisible":     []byte("PK"),
	} {
		if _, err := extract(a, "1.23.0", "certserver"); err == nil {
			t.Errorf("%s : accepté", name)
		}
	}

	// Image Docker : refusée avant tout appel à Docker si la signature ne convient pas.
	var answer any
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1.23.0/certmanager-image.json" {
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode(answer)
	}))
	defer ts.Close()
	c := &compose{conf: &Config{Releases: ts.URL}}
	for name, in := range map[string]imageInfo{
		"autre clé":         {"sha256:" + sum, signing.Sign(other, "1.23.0", signing.DockerImage, sum)},
		"autre version":     {"sha256:" + sum, signing.Sign(key, "1.22.0", signing.DockerImage, sum)},
		"programme":         {"sha256:" + sum, good},
		"sans empreinte":    {"latest", signing.Sign(key, "1.23.0", signing.DockerImage, "latest")},
		"signature absente": {"sha256:" + sum, ""},
	} {
		answer = in
		if err := c.prepare(context.Background(), "1.23.0"); err == nil || !strings.Contains(err.Error(), "signature refusée") {
			t.Errorf("%s : %v", name, err)
		}
	}
	if err := c.prepare(context.Background(), "1.24.0"); err == nil || !strings.Contains(err.Error(), "pas encore prête") {
		t.Error(err)
	}
}
