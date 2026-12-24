//go:build linux

package updater

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"certmanager/internal/proto"
)

// Un faux « docker » répond avec la liste des services.
func TestShareCompose(t *testing.T) {
	bin, dir := t.TempDir(), t.TempDir()
	services := func(s string) {
		os.WriteFile(filepath.Join(bin, "docker"), []byte("#!/bin/sh\nprintf '"+s+"'\n"), 0o755)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	services("certmanager\\n")
	file := filepath.Join(dir, "compose.yaml")
	os.WriteFile(file, []byte("un"), 0o600)
	u, _ := newFake(t)
	u.t = &compose{Service: "certmanager", Dir: dir, Files: []string{file}}
	read := func() proto.ComposeCopy {
		t.Helper()
		var c proto.ComposeCopy
		b, err := os.ReadFile(filepath.Join(u.data, proto.ComposeFile))
		if err != nil || json.Unmarshal(b, &c) != nil {
			t.Fatal(err)
		}
		return c
	}
	u.shareCompose(context.Background())
	if c := read(); c.Service != "certmanager" || len(c.Files) != 1 || string(c.Files[0].Content) != "un" {
		t.Errorf("%+v", c)
	}
	os.WriteFile(filepath.Join(dir, ".env"), []byte("A=1"), 0o600)
	u.shareCompose(context.Background())
	if c := read(); len(c.Files) != 2 || !c.Files[1].Env {
		t.Errorf("%+v", c)
	}
	os.Remove(filepath.Join(u.data, proto.ComposeFile)) // retour à d'anciennes données
	u.shareCompose(context.Background())
	read()

	services("certmanager\\nbase\\n")
	os.WriteFile(file, []byte("avec d'autres"), 0o600)
	u.shareCompose(context.Background())
	if c := read(); !c.Shared || len(c.Files) != 0 {
		t.Errorf("mots de passe d'autres services copiés : %+v", c)
	}
}
