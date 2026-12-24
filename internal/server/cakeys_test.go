package server

import (
	"bytes"
	"crypto/ed25519"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"certmanager/internal/pki"

	"filippo.io/age"
)

// Une installation d'avant la 1.20 a ses clés d'autorité en clair : elles sont chiffrées au démarrage, sans changer
// d'autorité, et une sauvegarde faite avant ou après reste utilisable.
func TestCAKeys(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	at := func(name string) string { return filepath.Join(dir, name) }
	plain := map[string][]byte{}
	write := func(crt, key string) {
		ca, k, _ := pki.NewCA("Ancienne")
		kp, _ := pki.KeyPEM(k)
		os.WriteFile(crt, []byte(pki.CertPEM(ca)), 0o644)
		os.WriteFile(key, []byte(kp), 0o600)
		plain[key] = []byte(kp)
	}
	ext := filepath.Join(outside, "ca.key")
	write(at("server-ca.crt"), at("server-ca.key"))
	write(at("ca-1.crt"), at("ca-1.key"))
	write(filepath.Join(outside, "ca.crt"), ext)
	os.WriteFile(filepath.Join(outside, "server.json"), []byte("{}"), 0o600)
	cfg := &Config{DataDir: dir, Listen: ":8443", Hostnames: []string{"localhost"}, path: filepath.Join(outside, "server.json"), Issuers: []IssuerConfig{
		{Name: "interne", Type: "local_ca", Days: 90, CACert: at("ca-1.crt"), CAKey: at("ca-1.key")},
		{Name: "externe", Type: "local_ca", Days: 90, CACert: filepath.Join(outside, "ca.crt"), CAKey: ext},
		{Name: "neuve", Type: "local_ca", Days: 90, CACert: at("ca-3.crt"), CAKey: at("ca-3.key")}}}
	id, _ := age.GenerateX25519Identity()
	backup := func(s *Server) []byte {
		var b bytes.Buffer
		if err := s.writeBackup(t.Context(), &b, t.TempDir(), signKey(id), id.Recipient()); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	fp := ""
	var saved []byte
	for i := range 2 { // le second démarrage relit les clés chiffrées
		s, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			fp = s.tls.caFingerprint()
		} else if s.tls.caFingerprint() != fp {
			t.Error("l'autorité reconnue par les agents a changé")
		}
		for _, k := range []string{"server-ca.key", "ca-1.key", "ca-3.key"} {
			b, _ := os.ReadFile(at(k))
			if st, _ := os.Stat(at(k)); st.Mode().Perm() != 0o600 {
				t.Error(k, st.Mode())
			}
			if _, err := pki.ParseKey(b); err == nil || !strings.Contains(string(b), caKeyBlock) {
				t.Errorf("%s : clé encore en clair", k)
			}
			if p, sealed, err := s.store.openCAKey(b); err != nil || !sealed || plain[at(k)] != nil && !bytes.Equal(p, plain[at(k)]) {
				t.Errorf("%s : %v", k, err)
			}
		}
		if b, _ := os.ReadFile(ext); !bytes.Equal(b, plain[ext]) {
			t.Error("une clé hors du dossier de données a été modifiée")
		}
		n := 0
		for _, e := range s.store.View().Events {
			if strings.HasSuffix(e.Message, "chiffrée") {
				n++
			}
		}
		if n != 2 {
			t.Errorf("%d clés notées au journal, 2 attendues", n)
		}
		saved = backup(s)
		s.Close()
	}

	restored := filepath.Join(t.TempDir(), "data")
	if err := RestoreBackup(io.Discard, bytes.NewReader(saved), id.String(), restored); err != nil {
		t.Fatal(err)
	}
	c2 := &Config{DataDir: restored, Listen: ":8443", Hostnames: []string{"localhost"}}
	s, err := New(c2)
	if err != nil {
		t.Fatal(err)
	}
	if s.tls.caFingerprint() != fp {
		t.Error("autre autorité après la restauration")
	}
	// Sauvegarde faite par une version précédente : clé en clair.
	os.WriteFile(filepath.Join(restored, "server-ca.key"), plain[at("server-ca.key")], 0o600)
	c2.path = cfg.path
	saved = backup(s)
	if _, err := readBackup(bytes.NewReader(saved), id, signKey(id).Public().(ed25519.PublicKey), t.TempDir(), false); err != nil {
		t.Error("ancienne sauvegarde refusée :", err)
	}
	s.Close()

	// Une clé chiffrée par une autre clé maîtresse ne démarre pas en silence avec une autre autorité.
	other, _ := OpenStore(t.TempDir())
	os.WriteFile(at("ca-1.key"), other.sealCAKey(plain[at("ca-1.key")]), 0o600)
	other.Close()
	if s, err := New(cfg); err == nil || !strings.Contains(err.Error(), "clé maîtresse") {
		t.Error("clé illisible acceptée", err)
		s.Close()
	}
}

// Un lien symbolique vers une clé rangée ailleurs n'est pas remplacé.
func TestCAKeyLink(t *testing.T) {
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	dir := filepath.Dir(st.path)
	link := filepath.Join(dir, "ca-1.key")
	os.Symlink(filepath.Join(t.TempDir(), "x"), link)
	if st.ownsFile(link) || st.ownsFile(filepath.Join(dir, "..", "x.key")) || !st.ownsFile(filepath.Join(dir, "neuf.key")) {
		t.Error("fichiers du dossier de données mal reconnus")
	}
}
