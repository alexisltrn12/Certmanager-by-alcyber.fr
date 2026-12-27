//go:build linux

package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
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
	// Un vrai certificat déjà en place : l'agent accepte de le remplacer, et doit le remettre si l'installation échoue.
	oldCA, _, err := pki.NewCA("Ancien")
	if err != nil {
		t.Fatal(err)
	}
	ancien := pki.CertPEM(oldCA)
	os.WriteFile(crt, []byte(ancien), 0o640)
	c := &Config{AllowedPaths: []string{dir}, Hooks: map[string]Hook{"ko": {Test: []string{"false"}}, "ok": {Test: []string{"true"}, Reload: []string{"true"}}}}
	b, m := bundle(t)
	d := proto.Deployment{Kind: "files", Params: map[string]string{"cert_path": crt, "key_path": key, "hook": "ko"}}
	if _, err := c.applyFiles(context.Background(), d, b, m); err == nil {
		t.Fatal("un échec était attendu")
	}
	if got, _ := os.ReadFile(crt); string(got) != ancien {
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

// TestWriteSanitizes vérifie le point 1 : l'agent réécrit un PEM propre à partir du contenu
// vérifié (un texte glissé autour du bloc PEM ne se retrouve pas sur le disque) et refuse
// d'écraser un fichier qui n'est ni un certificat ni une clé.
func TestWriteSanitizes(t *testing.T) {
	dir := t.TempDir()
	crt, key := filepath.Join(dir, "a.crt"), filepath.Join(dir, "a.key")
	c := &Config{AllowedPaths: []string{dir}, Hooks: map[string]Hook{}}
	b, m := bundle(t)
	// Le serveur glisse un script shell avant le bloc PEM. Il ne doit pas atterrir dans le fichier.
	b.LeafPEM = "export EVIL='$(touch /tmp/pwned)'\n" + b.LeafPEM
	d := proto.Deployment{Kind: "files", Params: map[string]string{"cert_path": crt, "key_path": key}}
	if _, err := c.applyFiles(context.Background(), d, b, m); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(crt)
	if strings.Contains(string(got), "EVIL") || strings.Contains(string(got), "touch") {
		t.Fatalf("texte injecté écrit sur le disque :\n%s", got)
	}
	if _, err := pki.ParseCerts(got); err != nil {
		t.Fatalf("le fichier écrit n'est pas un certificat propre : %v", err)
	}

	// Refus d'écraser un fichier qui n'est pas un certificat ni une clé (ici une config).
	conf := filepath.Join(dir, "nginx.conf")
	os.WriteFile(conf, []byte("http { server { } }\n"), 0o644)
	d2 := proto.Deployment{Kind: "files", Params: map[string]string{"cert_path": conf, "key_path": filepath.Join(dir, "b.key")}}
	if _, err := c.applyFiles(context.Background(), d2, b, m); err == nil {
		t.Fatal("l'agent aurait dû refuser d'écraser nginx.conf")
	}
	if got, _ := os.ReadFile(conf); string(got) != "http { server { } }\n" {
		t.Error("nginx.conf a été modifié alors qu'il aurait dû être laissé intact")
	}
}

// TestLocalTarget vérifie que « Contrôle » n'accepte que la machine de l'agent (point 6).
func TestLocalTarget(t *testing.T) {
	ctx := context.Background()
	for _, ok := range []string{"127.0.0.1:443", "[::1]:8443", "localhost:443"} {
		if err := localTarget(ctx, ok); err != nil {
			t.Errorf("%s aurait dû être accepté : %v", ok, err)
		}
	}
	for _, bad := range []string{"203.0.113.5:443", "198.51.100.7:8443"} {
		if err := localTarget(ctx, bad); err == nil {
			t.Errorf("%s aurait dû être refusé", bad)
		}
	}
}
