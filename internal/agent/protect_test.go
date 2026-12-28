//go:build linux

package agent

import (
	"os"
	"path/filepath"
	"testing"

	"certmanager/internal/pki"
	"certmanager/internal/proto"
)

// L'agent ne touche ni aux autorités reconnues par la machine, ni à une configuration désignée par un lien.
func TestProtectedFiles(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mixed := filepath.Join(dir, "certs")
	defer func(old []string) { mixedDirs = old }(mixedDirs)
	mixedDirs = []string{mixed}
	a, _, _ := pki.NewCA("A")
	b, _, _ := pki.NewCA("B")
	roots := pki.CertPEM(a, b)
	write(t, dir, map[string]string{"certs/liste.pem": roots, "site.conf": "server {}\n", "vieux.crt": pki.CertPEM(a)})
	for ln, to := range map[string]string{"lien.conf": "site.conf", "lien.pem": "certs/liste.pem", "lien.crt": "vieux.crt"} {
		if err := os.Symlink(to, filepath.Join(dir, ln)); err != nil {
			t.Skip(err)
		}
	}
	c := &Config{AllowedPaths: []string{dir}, P12Password: "x"}
	bun, m := bundle(t)
	put := func(p string, b *proto.Bundle, m *pki.Material) error {
		_, err := c.applyFiles(t.Context(), proto.Deployment{Kind: "files", Params: map[string]string{"combined_path": filepath.Join(dir, p)}}, b, m)
		return err
	}
	for _, p := range []string{"certs/liste.pem", "certs/ca-certificates.crt", "certs/0a1b2c3d.0", "lien.conf", "lien.pem"} {
		if put(p, bun, m) == nil {
			t.Errorf("%s écrit", p)
		}
	}
	for _, p := range []string{"certs/site.crt", "certs/site.crt", "lien.crt", "vieux.crt"} {
		if err := put(p, bun, m); err != nil {
			t.Error(p, err)
		}
	}
	ca, key, _ := pki.NewCA("C")
	cm := &pki.Material{Leaf: ca, Key: key}
	if put("certs/autorite.crt", bun, cm) == nil {
		t.Error("autorité ajoutée au dossier de la machine")
	}
	if err := put("autosigne.crt", bun, cm); err != nil {
		t.Error(err)
	}
	if got, _ := os.ReadFile(filepath.Join(mixed, "liste.pem")); string(got) != roots {
		t.Error("liste d'autorités modifiée")
	}
}

// Un retour en arrière n'efface que les fichiers d'un site géré.
func TestUndoKeepsFiles(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, map[string]string{"nginx.conf": "http {}\n", "acces.conf": "deny all;\n"})
	conf, sec, crt, key := filepath.Join(dir, "nginx.conf"), filepath.Join(dir, "acces.conf"), filepath.Join(dir, "a.crt"), filepath.Join(dir, "a.key")
	c := &Config{AllowedPaths: []string{dir}}
	b, m := bundle(t)
	if _, err := c.applyFiles(t.Context(), proto.Deployment{Kind: "files", Params: map[string]string{"cert_path": crt, "key_path": key}}, b, m); err != nil {
		t.Fatal(err)
	}
	for _, site := range []string{"", "x"} {
		p := map[string]string{"undo": "1", "site_id": site, "cert_path": conf, "chain_path": sec, "old_cert": crt, "old_key": key}
		if _, err := c.undoSite(t.Context(), proto.Deployment{Kind: "nginx", Params: p}); err == nil {
			t.Error("retour accepté")
		}
	}
	if !exists(conf) || !exists(sec) {
		t.Error("fichier effacé")
	}
}
