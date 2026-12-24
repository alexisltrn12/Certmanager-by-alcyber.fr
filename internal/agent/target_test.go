package agent

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"certmanager/internal/proto"
)

func TestReadyTarget(t *testing.T) {
	root := t.TempDir()
	at := func(p ...string) string { return filepath.Join(append([]string{root}, p...)...) }
	os.MkdirAll(at("ssl", "sites"), 0o755)
	os.WriteFile(at("ssl", "secret.key"), nil, 0o600)
	got := (&Config{AllowedPaths: []string{at("ssl") + "/", at("absent")}}).target()
	if got.More || !slices.Contains(got.Dirs, at("ssl")) || !slices.Contains(got.Dirs, at("ssl", "sites")) || slices.Contains(got.Dirs, at("absent")) || !slices.Contains(got.Allowed, at("absent")) {
		t.Errorf("%+v", got)
	}
	if slices.Contains(got.Dirs, at("ssl", "secret.key")) {
		t.Error("nom de fichier transmis")
	}

	// Un dossier lié est annoncé, mais son contenu n'est pas parcouru : la liste est alors incomplète.
	os.MkdirAll(at("ailleurs", "x"), 0o755)
	if err := os.Symlink(at("ailleurs"), at("ssl", "lien")); err != nil {
		t.Skip(err)
	}
	if got = (&Config{AllowedPaths: []string{at("ssl")}}).target(); !got.More || !slices.Contains(got.Dirs, at("ssl", "lien")) {
		t.Errorf("%+v", got)
	}
	// Racine liée : les deux écritures du chemin sont connues.
	os.Symlink(at("ailleurs"), at("raccourci"))
	if got = (&Config{AllowedPaths: []string{at("raccourci")}}).target(); !slices.Contains(got.Dirs, at("raccourci", "x")) || !slices.Contains(got.Dirs, at("ailleurs", "x")) {
		t.Errorf("%+v", got)
	}

	for i := range proto.MaxDirs + 1 {
		os.Mkdir(at("ailleurs", "d"+string(rune('a'+i%26))+string(rune('a'+i/26))), 0o755)
	}
	if got = (&Config{AllowedPaths: []string{at("ailleurs")}}).target(); !got.More || len(got.Dirs) != proto.MaxDirs {
		t.Error(got.More, len(got.Dirs))
	}
}
