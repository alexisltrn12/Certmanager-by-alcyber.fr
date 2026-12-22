//go:build linux

package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"certmanager/internal/pki"
	"certmanager/internal/proto"
)

func bundle(t *testing.T) (*proto.Bundle, *pki.Material) {
	t.Helper()
	ca, caKey, err := pki.NewCA("Test")
	if err != nil {
		t.Fatal(err)
	}
	key, _ := pki.NewKey("ecdsa")
	leaf, err := pki.Sign(ca, caKey, key.Public(), []string{"a.test"}, 30)
	if err != nil {
		t.Fatal(err)
	}
	kp, _ := pki.KeyPEM(key)
	return &proto.Bundle{LeafPEM: pki.CertPEM(leaf), KeyPEM: kp, Fingerprint: pki.SHA256(leaf), Domains: []string{"a.test"}}, &pki.Material{Leaf: leaf, Key: key}
}

func TestRollback(t *testing.T) {
	dir := t.TempDir()
	crt, key := filepath.Join(dir, "a.crt"), filepath.Join(dir, "a.key")
	os.WriteFile(crt, []byte("ancien"), 0o640)
	c := &Config{AllowedPaths: []string{dir}, Hooks: map[string]Hook{"ko": {Test: []string{"false"}}, "ok": {Test: []string{"true"}, Reload: []string{"true"}}}}
	b, m := bundle(t)
	d := proto.Deployment{Kind: "files", Params: map[string]string{"cert_path": crt, "key_path": key, "hook": "ko"}}
	if _, err := c.applyFiles(context.Background(), d, b, m); err == nil {
		t.Fatal("un échec était attendu")
	}
	if got, _ := os.ReadFile(crt); string(got) != "ancien" {
		t.Error("ancien certificat non restauré")
	}
	if _, err := os.Stat(key); !os.IsNotExist(err) {
		t.Error("la nouvelle clé aurait dû être retirée")
	}
	d.Params["hook"] = "ok"
	if _, err := c.applyFiles(context.Background(), d, b, m); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(key); st == nil || st.Mode().Perm() != 0o600 {
		t.Error("droits de la clé incorrects")
	}
}

func TestCheckPath(t *testing.T) {
	dir, out := t.TempDir(), t.TempDir()
	os.Symlink(out, filepath.Join(dir, "lien"))
	c := &Config{AllowedPaths: []string{dir}}
	if _, err := c.checkPath(filepath.Join(dir, "a.crt")); err != nil {
		t.Error(err)
	}
	for _, p := range []string{"a.crt", dir + "/../x", out + "/x", dir + "/lien/x", dir + "-autre/x", dir} {
		if _, err := c.checkPath(p); err == nil {
			t.Errorf("%s aurait dû être refusé", p)
		}
	}
}
