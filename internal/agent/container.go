package agent

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Un service web dans un conteneur Docker. Ses fichiers sont lus tels qu'il les voit, et modifiés dans les dossiers de la
// machine montés dans le conteneur : ce qui n'est que dans le conteneur disparaîtrait avec lui.
//
// Un conteneur n'est pas digne de confiance : ses liens symboliques sont suivis chez lui, jamais sur la machine, et tous les
// accès passent par os.Root, qui ne sort pas du dossier ouvert même si un lien change entre-temps.

type container struct {
	id     string
	pidNS  string // espaces de noms du conteneur, d'après Docker
	mntNS  string
	name   string
	kind   string // nginx ou apache
	image  string
	labels map[string]string
	root   *os.Root            // les fichiers, vus du conteneur
	mounts []mount             // le plus précis d'abord
	host   bool                // utilise directement le réseau de la machine
	ports  map[string][]string // port du conteneur -> adresses publiées sur la machine
	ip     string              // à défaut de port publié

	pid, uid, gid int    // processus principal, et son compte
	exe, cmd      string // son programme et sa ligne de commande
	templates     string // dossier des modèles que l'image recopie à chaque démarrage
	peers         []*container
}

// mount est un dossier (ou un seul fichier) de la machine monté dans un conteneur. Src est vide s'il n'est pas sur la machine.
type mount struct {
	Src  string `json:"src"`
	Dst  string `json:"dst"`
	File bool   `json:"file,omitempty"`
	Ino  uint64 `json:"ino,omitempty"` // d'un fichier monté seul, tel que le conteneur le voit
}

// below donne la place de p dans dir, si p s'y trouve.
func below(dir, p string) (string, bool) {
	if dir == "" {
		return "", false
	}
	rel, err := filepath.Rel(dir, p)
	if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", false
	}
	return rel, true
}

// inRoot écrit un chemin absolu du conteneur comme os.Root l'attend.
func inRoot(p string) string {
	if p = strings.TrimPrefix(path.Clean(p), "/"); p == "" {
		return "."
	}
	return p
}

// resolve suit les liens symboliques comme le ferait le conteneur.
func (b *container) resolve(p string) (string, error) {
	todo := strings.Split(path.Clean(p), "/")
	cur := "/"
	for links := 0; len(todo) > 0; {
		name := todo[0]
		todo = todo[1:]
		if name == "" || name == "." {
			continue
		}
		next := path.Join(cur, name)
		if name == ".." {
			cur = next
			continue
		}
		st, err := b.root.Lstat(inRoot(next))
		if err != nil {
			return "", err
		}
		if st.Mode()&fs.ModeSymlink == 0 {
			cur = next
			continue
		}
		if links++; links > 40 {
			return "", errUnusual
		}
		to, err := b.root.Readlink(inRoot(next))
		if err != nil {
			return "", err
		}
		if path.IsAbs(to) {
			cur = "/"
		}
		todo = append(strings.Split(to, "/"), todo...)
	}
	return cur, nil
}

func (b *container) stat(p string) (os.FileInfo, error) {
	real, err := b.resolve(p)
	if err != nil {
		return nil, err
	}
	return b.root.Lstat(inRoot(real))
}

// lstat ne suit pas un lien en dernière position.
func (b *container) lstat(p string) (os.FileInfo, error) {
	dir, err := b.resolve(path.Dir(p))
	if err != nil {
		return nil, err
	}
	return b.root.Lstat(inRoot(path.Join(dir, path.Base(p))))
}

// glob n'accepte un motif que dans le nom du fichier.
func (b *container) glob(pattern string) ([]string, error) {
	dir, base := path.Split(pattern)
	if strings.ContainsAny(dir, "*?[") {
		return nil, errUnusual
	}
	real, err := b.resolve(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	f, err := b.root.OpenFile(inRoot(real), os.O_RDONLY|openNow, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	names, err := f.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	slices.Sort(names)
	var out []string
	for _, n := range names {
		ok, err := path.Match(base, n)
		if err != nil {
			return nil, err
		}
		if ok && (!strings.HasPrefix(n, ".") || strings.HasPrefix(base, ".")) {
			out = append(out, path.Join(dir, n))
		}
	}
	return out, nil
}

// mapped traduit un chemin du conteneur en chemin de la machine, sans vérifier.
func (b *container) mapped(p string) (string, *mount) {
	for i, m := range b.mounts {
		if rel, ok := below(m.Dst, p); ok {
			if m.Src == "" || m.File && rel != "." {
				return "", nil
			}
			return filepath.Join(m.Src, rel), &b.mounts[i]
		}
	}
	return "", nil
}

// inside fait l'inverse : où le conteneur voit ce fichier de la machine.
func (b *container) inside(host string) string {
	if host == "" {
		return ""
	}
	for _, m := range b.mounts {
		if rel, ok := below(m.Src, host); ok {
			if p := path.Join(m.Dst, rel); !m.File || rel == "." {
				if back, _ := b.mapped(p); back == filepath.Clean(host) {
					return p
				}
			}
		}
	}
	return ""
}

// same vérifie que ce chemin de la machine et celui du conteneur désignent bien le même fichier.
func (b *container) same(host, p string) bool {
	x, err := os.Stat(host)
	if err != nil {
		return false
	}
	y, err := b.stat(p)
	return err == nil && os.SameFile(x, y)
}

// onHost donne le chemin de la machine pour un fichier du conteneur, ou vide s'il n'y est pas.
func (b *container) onHost(p string) string {
	if h, _ := b.mapped(p); h != "" && b.same(h, p) {
		return h
	}
	if real, err := b.resolve(p); err == nil {
		if h, _ := b.mapped(real); h != "" && b.same(h, p) {
			return h
		}
	}
	return ""
}

// label nomme un fichier qui n'existe que dans le conteneur.
func (b *container) label(p string) string { return b.name + ":" + p }

func (b *container) read(p string) (*confFile, error) {
	real, err := b.resolve(p)
	if err != nil {
		return nil, err
	}
	f, err := b.root.OpenFile(inRoot(real), os.O_RDONLY|openNow, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := &confFile{path: p, real: b.label(real), inner: real}
	if out.data, err = readRegular(f, maxConfSize); err != nil {
		return nil, err
	}
	if h, _ := b.mapped(real); h != "" {
		out.stale = !b.same(h, real)
		if !out.stale {
			out.real, out.onHost = h, true
		}
	}
	return out, nil
}

// certDir choisit où écrire le nouveau certificat : à côté de l'actuel, dans un dossier à part.
func (b *container) certDir(cert string) (string, error) {
	dir := path.Dir(cert)
	if x, _, ok := strings.Cut(dir, "/live/"); ok { // le dossier « live » appartient à Certbot
		dir = x
	}
	real, err := b.resolve(dir)
	if err == nil {
		if h, m := b.mapped(real); h != "" && !m.File && b.same(h, real) {
			if path.Base(real) != "certmanager" {
				h = filepath.Join(h, "certmanager")
			}
			return h, nil
		}
	}
	return "", fmt.Errorf("le certificat est monté fichier par fichier dans le conteneur : montez plutôt son dossier %s", dir)
}

// Ces images réécrivent elles-mêmes leur configuration.
var selfWritten = regexp.MustCompile(`(?i)nginx-proxy|proxy-manager|npmplus|docker-gen|ingress|mailcow/`)

// refusal dit pourquoi un site de ce conteneur ne peut pas être modifié durablement.
func (b *container) refusal() error {
	switch {
	case selfWritten.MatchString(b.image):
		return fmt.Errorf("l'image %s écrit elle-même sa configuration : gérez le certificat dans cet outil", b.image)
	case b.labels["com.docker.swarm.service.name"] != "" || b.labels["io.kubernetes.pod.name"] != "":
		return errors.New("ce conteneur est créé par Docker Swarm ou Kubernetes, qui peut le remplacer à tout moment")
	}
	return nil
}

// checkEdits refuse un changement qui serait perdu, ou qui toucherait un autre conteneur.
func (b *container) checkEdits(edits []setting) error {
	for _, e := range edits {
		f := e.d.file
		if f.stale {
			return fmt.Errorf("%s a été remplacé sur la machine, et le conteneur utilise encore l'ancien : redémarrez le conteneur, puis relancez l'analyse", f.inner)
		}
		if !f.onHost {
			return fmt.Errorf("%s est à l'intérieur du conteneur et serait perdu avec lui : montez ce fichier depuis la machine", f.inner)
		}
		if b.templates != "" {
			if _, err := b.stat(path.Join(b.templates, path.Base(f.inner)+".template")); err == nil {
				return fmt.Errorf("%s est recréé à chaque démarrage du conteneur à partir d'un modèle : changez le modèle", f.inner)
			}
		}
		for _, o := range b.peers {
			if o.name != b.name && o.mountsHost(f.real) {
				return fmt.Errorf("%s sert aussi au conteneur %s", f.real, o.name)
			}
		}
	}
	return nil
}

func (b *container) mountsHost(p string) bool {
	return slices.ContainsFunc(b.mounts, func(m mount) bool {
		src, err := filepath.EvalSymlinks(m.Src)
		if m.Src == "" || err != nil {
			return false
		}
		if real, err := filepath.EvalSymlinks(p); err == nil {
			p = real
		}
		_, ok := below(src, p)
		return ok
	})
}

// reach donne les adresses de la machine qui mènent aux ports où le service écoute dans le conteneur.
func (b *container) reach(listen []string) []string {
	if b.host {
		return listen
	}
	out := []string{}
	for _, l := range listen {
		h, port, err := net.SplitHostPort(l)
		if err != nil {
			continue
		}
		if len(b.ports[port]) > 0 {
			for _, a := range b.ports[port] {
				out = add(out, a)
			}
		} else if b.ip != "" && !(h != "127.0.0.1" && net.ParseIP(h).IsLoopback()) {
			out = add(out, net.JoinHostPort(b.ip, port))
		}
	}
	return out
}

// published traduit une adresse publiée par Docker en adresse à interroger depuis la machine.
func published(ip, port string) string {
	switch ip {
	case "", "0.0.0.0", "::":
		ip = "127.0.0.1"
	}
	return net.JoinHostPort(ip, port)
}

func (b *container) close() {
	if b != nil && b.root != nil {
		b.root.Close()
	}
}

// ---- Écrire dans un dossier monté ----

// mountFor trouve le montage par lequel écrire ce fichier.
func (b *container) mountFor(host string) (*mount, error) {
	if p := b.inside(host); p != "" {
		_, m := b.mapped(p)
		return m, nil
	}
	return nil, fmt.Errorf("%s n'est plus visible depuis le conteneur %s", host, b.name)
}

func (m *mount) open(p string) (*os.Root, string, error) {
	rel, ok := below(m.Src, p)
	if !ok || m.File {
		return nil, "", errUnusual
	}
	root, err := os.OpenRoot(m.Src)
	return root, rel, err
}

// openFile ouvre un fichier monté seul, et vérifie que c'est encore celui du conteneur : un lien a pu prendre sa place.
func (m *mount) openFile(flag int) (*os.File, error) {
	f, err := os.OpenFile(m.Src, flag|openNow, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err == nil && (!st.Mode().IsRegular() || m.Ino != 0 && inode(st) != m.Ino) {
		err = fmt.Errorf("%s a été remplacé sur la machine, et le conteneur utilise encore l'ancien : redémarrez le conteneur, puis relancez l'analyse", m.Src)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// snapshot garde un fichier avant de le changer. Sans montage, c'est un fichier ordinaire de la machine.
func (m *mount) snapshot(p string) (saved, error) {
	if m == nil {
		return snapshot(p)
	}
	s := saved{path: p, in: m}
	var f *os.File
	var err error
	if m.File {
		f, err = m.openFile(os.O_RDONLY)
	} else {
		root, rel, e := m.open(p)
		if e != nil {
			return s, e
		}
		defer root.Close()
		st, e := root.Lstat(rel)
		if errors.Is(e, fs.ErrNotExist) {
			return s, nil
		}
		if e == nil && !st.Mode().IsRegular() {
			e = fmt.Errorf("%s n'est pas un fichier", p)
		}
		if e != nil {
			return s, e
		}
		f, err = root.OpenFile(rel, os.O_RDONLY|openNow, 0)
	}
	if err != nil {
		return s, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return s, err
	}
	s.exists, s.mode, s.own = true, st.Mode().Perm(), sameOwner(st, p)
	s.data, err = readRegular(f, maxConfSize)
	return s, err
}

func (m *mount) replace(p string, data []byte, mode os.FileMode, own func(*os.File) error) error {
	if m == nil {
		return replaceFile(p, data, mode, own)
	}
	if m.File {
		// Un fichier monté seul doit rester le même : le conteneur garderait l'ancien. Le journal couvre un arrêt au milieu.
		f, err := m.openFile(os.O_WRONLY)
		if err != nil {
			return err
		}
		if err = f.Truncate(0); err == nil {
			_, err = f.Write(data)
		}
		return errors.Join(err, f.Sync(), f.Close())
	}
	root, rel, err := m.open(p)
	if err != nil {
		return err
	}
	defer root.Close()
	id := make([]byte, 8)
	rand.Read(id)
	tmp := filepath.Join(filepath.Dir(rel), ".certagent-"+hex.EncodeToString(id))
	f, err := root.OpenFile(tmp, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer root.Remove(tmp)
	if own != nil {
		err = own(f)
	}
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return root.Rename(tmp, rel)
}

func (m *mount) remove(p string) error {
	if m == nil {
		return os.Remove(p)
	}
	root, rel, err := m.open(p)
	if err != nil {
		return err
	}
	defer root.Close()
	return root.Remove(rel)
}

func (m *mount) mkdir(p string) error {
	if m == nil {
		if err := os.Mkdir(p, 0o755); err != nil {
			return err
		}
		return os.Chmod(p, 0o755) // le service tourne avec un umask strict
	}
	root, rel, err := m.open(p)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := root.Mkdir(rel, 0o755); err != nil {
		return err
	}
	return root.Chmod(rel, 0o755)
}
