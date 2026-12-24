//go:build linux

package updater

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"

	"certmanager/internal/proto"
)

const maxCompose = 256 << 10

// read relève compose.yaml et .env. Avec d'autres services dans le même projet, leurs mots de passe n'ont rien à faire
// dans Certmanager : seul ce fait est noté.
func (c *compose) read(ctx context.Context) (*proto.ComposeCopy, error) {
	out := &proto.ComposeCopy{Service: c.Service}
	env := c.EnvFiles
	if p := filepath.Join(c.Dir, ".env"); len(env) == 0 {
		if _, err := os.Stat(p); err == nil {
			env = []string{p}
		}
	}
	for i, p := range append(append([]string{}, c.Files...), env...) {
		b, err := readRegular(p)
		if err != nil {
			return nil, err
		}
		out.Files = append(out.Files, proto.ComposeEntry{Path: p, Env: i >= len(c.Files), Content: b})
	}
	services, err := c.cmd(ctx, "--profile", "*", "config", "--services")
	if err != nil {
		return nil, err
	}
	if len(strings.Fields(services)) != 1 {
		out.Shared, out.Files = true, nil
	}
	return out, nil
}

func readRegular(p string) ([]byte, error) {
	st, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > maxCompose {
		return nil, fmt.Errorf("%s n'est pas un fichier ordinaire, ou il est trop gros", p)
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxCompose))
}

// changed évite de lancer Docker chaque minute quand aucun fichier n'a bougé.
func (c *compose) changed() bool {
	var now strings.Builder
	for _, p := range append(append([]string{filepath.Join(c.Dir, ".env")}, c.Files...), c.EnvFiles...) {
		if st, err := os.Stat(p); err == nil {
			fmt.Fprintln(&now, p, st.Size(), st.ModTime().UnixNano())
		}
	}
	if now.String() == c.seen {
		return false
	}
	c.seen = now.String()
	return true
}

// shareCompose dépose la copie dans le dossier de données. Un échec n'empêche rien d'autre.
func (u *Updater) shareCompose(ctx context.Context) {
	c, ok := u.t.(*compose)
	if !ok {
		return
	}
	root, err := os.OpenRoot(u.data)
	if err != nil {
		return
	}
	defer root.Close()
	_, err = root.Lstat(proto.ComposeFile)
	if !c.changed() && !errors.Is(err, fs.ErrNotExist) {
		return
	}
	var b bytes.Buffer
	in, err := c.read(ctx)
	if err == nil {
		err = json.NewEncoder(&b).Encode(in)
	}
	if err == nil {
		err = u.writeData(proto.ComposeFile, b.Bytes())
	}
	if err != nil {
		c.seen = "" // nouvel essai dans une minute
		if err.Error() != c.shareErr {
			log.Printf("copie de compose.yaml pour la sauvegarde : %v", err)
		}
		c.shareErr = err.Error()
		return
	}
	c.shareErr = ""
}
