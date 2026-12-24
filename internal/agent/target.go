package agent

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"certmanager/internal/proto"
)

const maxDepth = 4

// target décrit ce que cette machine peut recevoir, pour prévenir avant une installation vouée à l'échec.
// Seuls les noms des dossiers autorisés sont transmis, jamais ceux des fichiers.
func (c *Config) target() *proto.Target {
	t := &proto.Target{Services: map[string]string{}, Allowed: []string{}, Dirs: []string{}}
	kinds := []string{"nginx", "apache", "haproxy"}
	if runtime.GOOS == "windows" {
		if _, err := os.Stat(filepath.Join(os.Getenv("SystemRoot"), "System32", "inetsrv", "appcmd.exe")); err != nil {
			t.Services["iis"] = "IIS introuvable sur ce serveur"
		}
	}
	for _, k := range kinds {
		if _, err := builtinHook(k); err != nil {
			t.Services[k] = err.Error()
		}
	}
	for _, p := range []string{"apt", "dnf", "zypper"} {
		if t.Packages == "" && runtime.GOOS != "windows" && first(p) != "" {
			t.Packages = p
		}
	}
	for _, a := range c.AllowedPaths {
		a = filepath.Clean(a)
		t.Allowed = append(t.Allowed, a)
		real, err := filepath.EvalSymlinks(a)
		if err != nil {
			continue
		}
		roots := []string{a}
		if real != a {
			t.Allowed = append(t.Allowed, real)
			roots = append(roots, real)
		}
		for _, root := range roots {
			addDirs(t, root, real)
		}
	}
	return t
}

// addDirs ajoute les sous-dossiers de real, écrits à partir de root.
func addDirs(t *proto.Target, root, real string) {
	filepath.WalkDir(real, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			t.More = true
			return nil
		}
		dir := e.IsDir()
		if e.Type()&fs.ModeSymlink != 0 {
			st, err := os.Stat(p)
			dir = err == nil && st.IsDir()
			t.More = t.More || dir // ses sous-dossiers ne sont pas parcourus
		}
		if !dir {
			return nil
		}
		rel, err := filepath.Rel(real, p)
		if err != nil {
			return nil
		}
		if len(t.Dirs) >= proto.MaxDirs {
			t.More = true
			return filepath.SkipAll
		}
		if rel != "." && strings.Count(rel, string(filepath.Separator)) >= maxDepth {
			t.More = true
			return filepath.SkipDir
		}
		t.Dirs = append(t.Dirs, filepath.Join(root, rel))
		return nil
	})
}
