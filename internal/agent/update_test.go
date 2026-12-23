package agent

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"certmanager/internal/proto"
	"certmanager/internal/signing"
)

func content(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestSwapRestore(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "certagent")
	fresh := sibling(bin, ".new")
	os.WriteFile(bin, []byte("ancien"), 0o755)
	os.WriteFile(fresh, []byte("nouveau"), 0o755)
	if err := swap(bin, fresh); err != nil || content(t, bin) != "nouveau" || content(t, oldPath(bin)) != "ancien" {
		t.Fatal(err)
	}
	if err := restore(bin); err != nil || content(t, bin) != "ancien" {
		t.Fatal(err)
	}
	if err := restore(bin); err == nil || content(t, bin) != "ancien" {
		t.Error("sans ancienne version, rien ne doit changer")
	}
}

// Rien de ce qui est refusé ne doit remplacer le programme, et l'échec doit être annoncé.
func TestUpdateRefused(t *testing.T) {
	self, _ := os.Executable()
	before, _ := os.Stat(self)
	saved := signing.Keys
	defer func() { signing.Keys = saved }()
	pub, key, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	signing.Keys = []ed25519.PublicKey{pub}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("autre contenu")) }))
	defer srv.Close()
	platform := runtime.GOOS + "-" + runtime.GOARCH
	for _, x := range []struct{ version, sig, want string }{
		{"99.0.0", signing.Sign(other, "99.0.0", platform, "aa"), "signature refusée : ce n'est pas une version officielle"},
		{proto.AgentVersion, signing.Sign(key, proto.AgentVersion, platform, "aa"), "la version " + proto.AgentVersion + " n'est pas plus récente que la version " + proto.AgentVersion},
		{"99.0.0", signing.Sign(key, "99.0.0", platform, "aa"), "fichier reçu incomplet ou modifié"},
	} {
		c := &Config{Server: srv.URL, dir: t.TempDir(), bin: self}
		if err := c.update(context.Background(), srv.Client(), &proto.Update{ID: "u", Version: x.version, SHA256: "aa", Signature: x.sig}); errors.Is(err, ErrRestart) {
			t.Fatal("version installée à tort")
		}
		if st := c.updateStatus(); st == nil || st.ID != "u" || st.Message != x.want {
			t.Errorf("%+v, attendu %q", st, x.want)
		}
	}
	if after, err := os.Stat(self); err != nil || !os.SameFile(before, after) {
		t.Error("programme remplacé")
	}
	if _, err := os.Stat(sibling(self, ".new")); err == nil {
		t.Error("fichier refusé laissé sur le disque")
	}
}
