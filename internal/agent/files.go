package agent

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"certmanager/internal/pki"
	"certmanager/internal/proto"
)

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	return replaceFile(path, data, mode, nil)
}

// replaceFile écrit à côté puis renomme : le service ne lit jamais un fichier à moitié écrit.
func replaceFile(path string, data []byte, mode os.FileMode, own func(*os.File) error) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".certagent-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if own != nil {
		err = own(f)
	}
	if err == nil && runtime.GOOS != "windows" {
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
	return os.Rename(f.Name(), path)
}

func run(ctx context.Context, argv []string, env ...string) (string, error) {
	out, err := runFull(ctx, argv, env...)
	return tail(out), err
}

func tail(out string) string {
	if len(out) > 1500 {
		out = strings.ToValidUTF8(out[len(out)-1500:], "")
	}
	return out
}

// runFull rend toute la sortie ; run n'en garde que la fin, pour les messages.
func runFull(ctx context.Context, argv []string, env ...string) (string, error) {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), env...)
	cmd.WaitDelay = 5 * time.Second
	b, err := cmd.CombinedOutput()
	out := strings.TrimSpace(strings.ToValidUTF8(string(b), "?"))
	if err != nil {
		return out, fmt.Errorf("%s : %v : %s", strings.Join(argv, " "), err, tail(out))
	}
	return out, nil
}

const maxOutput = 64 << 20

// capped arrête une commande qui écrit sans fin : elle remplirait la mémoire de la machine.
type capped struct{ buf *bytes.Buffer } // sans exposer ReadFrom, qui contournerait la limite

func (c *capped) Write(b []byte) (int, error) {
	if c.buf.Len()+len(b) > maxOutput {
		return 0, errors.New("réponse trop longue")
	}
	return c.buf.Write(b)
}

// runOut ne rend que la sortie normale : « docker exec » peut glisser les messages d'erreur au milieu d'une ligne.
func runOut(ctx context.Context, argv []string) (string, error) {
	var out, msg bytes.Buffer
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdout, cmd.Stderr, cmd.WaitDelay = &capped{&out}, &capped{&msg}, 5*time.Second
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s : %v : %s", strings.Join(argv, " "), err, tail(strings.TrimSpace(strings.ToValidUTF8(msg.String(), "?"))))
	}
	return strings.ToValidUTF8(out.String(), "?"), nil
}

// checkPath refuse tout chemin hors des dossiers autorisés sur cette machine,
// liens symboliques compris.
func (c *Config) checkPath(p string) (string, error) {
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("le chemin %s doit être absolu", p)
	}
	p = filepath.Clean(p)
	parent, err := filepath.EvalSymlinks(filepath.Dir(p))
	if err != nil {
		return "", fmt.Errorf("le dossier de %s n'existe pas", p)
	}
	for _, a := range c.AllowedPaths {
		root, err := filepath.EvalSymlinks(a)
		if err != nil {
			continue
		}
		rel, err := filepath.Rel(root, parent)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			if st, err := os.Stat(p); err == nil && !st.Mode().IsRegular() {
				return "", fmt.Errorf("%s n'est pas un fichier", p)
			}
			return filepath.Join(parent, filepath.Base(p)), nil
		}
	}
	return "", fmt.Errorf("%s est hors des dossiers autorisés (allowed_paths dans agent.json)", p)
}

type saved struct {
	path   string
	exists bool
	link   string
	data   []byte
	mode   os.FileMode
	own    func(*os.File) error
	in     *mount // pour un service en conteneur
}

func snapshot(path string) (saved, error) {
	s := saved{path: path}
	st, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	s.exists = true
	if st.Mode()&os.ModeSymlink != 0 {
		s.link, err = os.Readlink(path)
		return s, err
	}
	s.mode, s.own = st.Mode().Perm(), sameOwner(st, path)
	s.data, err = os.ReadFile(path)
	return s, err
}

func (s saved) restore() error {
	if !s.exists {
		if err := s.in.remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if s.link != "" {
		os.Remove(s.path)
		return os.Symlink(s.link, s.path)
	}
	return s.in.replace(s.path, s.data, s.mode, s.own)
}

// isCertOrKey indique si des octets déjà présents sont un certificat, une clé, ou (pour un PFX) un
// fichier binaire, et non un fichier texte comme une configuration. Un fichier vide est accepté.
func isCertOrKey(data []byte, bin bool) bool {
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return true
	}
	if bin {
		return data[0] == 0x30 // séquence DER : un PFX, pas un fichier texte de configuration
	}
	if _, err := pki.ParseCerts(data); err == nil {
		return true
	}
	_, err := pki.ParseKey(data)
	return err == nil
}

var (
	// Dossiers d'où la machine tire ses autorités reconnues : rien n'y est écrit.
	storeDirs = []string{"/etc/pki/ca-trust", "/etc/ca-certificates", "/usr/share/ca-certificates", "/usr/local/share/ca-certificates", "/usr/share/pki"}
	// Dossiers partagés entre ces autorités et les certificats des services : une autorité n'y est pas écrite.
	mixedDirs  = []string{"/etc/ssl/certs", "/etc/pki/tls/certs"}
	storeNames = []string{"ca-certificates.crt", "ca-bundle.crt", "ca-bundle.trust.crt", "tls-ca-bundle.pem", "ca-bundle.pem"}
	hashName   = regexp.MustCompile(`^[0-9a-f]{8}\.r?[0-9]+$`) // nom sous lequel OpenSSL cherche une autorité
)

func inDirs(path string, dirs []string) bool {
	return slices.ContainsFunc(dirs, func(d string) bool {
		if real, err := filepath.EvalSymlinks(d); err == nil {
			d = real
		}
		_, ok := below(d, path)
		return ok
	})
}

// checkTrust refuse un emplacement qui changerait les autorités reconnues par la machine.
func checkTrust(path string, leaf *x509.Certificate) error {
	base := filepath.Base(path)
	if slices.Contains(storeNames, base) || path == "/etc/ssl/cert.pem" || path == "/etc/pki/tls/cert.pem" || hashName.MatchString(base) || inDirs(path, storeDirs) ||
		leaf.IsCA && inDirs(path, mixedDirs) {
		return fmt.Errorf("%s contient des autorités reconnues par cette machine : l'agent refuse d'y toucher", path)
	}
	return nil
}

// isStore reconnaît une liste d'autorités : un certificat de service, même avec sa chaîne, n'a pas plusieurs racines.
func isStore(data []byte) bool {
	certs, _ := pki.ParseCerts(data)
	n := 0
	for _, c := range certs {
		if c.IsCA && bytes.Equal(c.RawIssuer, c.RawSubject) {
			n++
		}
	}
	return n > 1
}

func (c *Config) applyFiles(ctx context.Context, d proto.Deployment, b *proto.Bundle, m *pki.Material) (string, error) {
	p := d.Params
	setOwner, err := ownerFunc(p["owner"], p["group"])
	if err != nil {
		return "", err
	}

	site := &siteChange{}
	if p["site_id"] != "" {
		if site, err = c.prepareSite(ctx, d, m); err != nil {
			return "", err
		}
		defer site.box.close()
		defer func() {
			if site.mkdir != "" {
				site.mkdirIn.remove(site.mkdir) // sans effet s'il contient les fichiers installés
			}
		}()
	}
	var hook Hook
	if site.box != nil {
		hook = site.hook
	} else if hook, err = c.hookFor(d.Kind, p["hook"]); err != nil {
		return "", err
	}
	// place dit où écrire, dans les dossiers autorisés seulement ; pour un conteneur, à travers son montage.
	place := func(path string) (string, *mount, error) {
		real, err := c.checkPath(path)
		if err != nil || site.box == nil {
			return real, nil, err
		}
		m, err := site.box.mountFor(path)
		return filepath.Clean(path), m, err
	}

	type file struct {
		path   string
		data   []byte
		secret bool
		guard  bool // vérifier qu'on n'écrase pas autre chose qu'un certificat ou une clé
		bin    bool // contenu binaire (PFX) : l'ancien fichier doit être un PFX, pas un fichier texte
		in     *mount
	}
	var files []file
	add := func(param string, data []byte, secret, bin bool) error {
		if p[param] == "" || p["undo"] != "" { // un retour en arrière ne change que la configuration
			return nil
		}
		path, in, err := place(p[param])
		if err != nil {
			return err
		}
		for _, f := range files {
			if f.path == path {
				return fmt.Errorf("%s est indiqué deux fois", path)
			}
		}
		files = append(files, file{path, data, secret, true, bin, in})
		return nil
	}
	// L'agent réécrit lui-même le certificat et la clé à partir du contenu vérifié, et non des
	// octets reçus tels quels : un texte glissé autour d'un bloc PEM ne peut pas se retrouver sur
	// le disque, et le fichier ne contient que le certificat et sa chaîne.
	leafPEM := pki.CertPEM(m.Leaf)
	chainPEM := pki.CertPEM(m.Chain...)
	keyPEM, err := pki.KeyPEM(m.Key)
	if err != nil {
		return "", err
	}
	chainFile := chainPEM
	if chainFile == "" {
		chainFile = leafPEM // un fichier de chaîne vide empêche Apache de démarrer
	}
	var p12 []byte
	if p["p12_path"] != "" {
		if p12, err = pki.EncodePFX(m, c.P12Password); err != nil {
			return "", err
		}
	}
	if err := errors.Join(
		add("key_path", []byte(keyPEM), true, false),
		add("cert_path", []byte(leafPEM+chainPEM), false, false),
		add("chain_path", []byte(chainFile), false, false),
		add("combined_path", []byte(leafPEM+chainPEM+keyPEM), true, false),
		add("p12_path", p12, true, true),
	); err != nil {
		return "", err
	}

	// La configuration en dernier : elle ne désigne jamais un fichier qui n'existe pas encore.
	for _, path := range slices.Sorted(maps.Keys(site.edits)) {
		real, in, err := place(path)
		if err != nil {
			return "", err
		}
		files = append(files, file{real, site.edits[path], false, false, false, in})
	}

	var undo []saved
	var data [][]byte
	for _, f := range files {
		s, err := f.in.snapshot(f.path)
		if err != nil {
			return "", err
		}
		if want, ok := site.reads[f.path]; ok && !bytes.Equal(want, s.data) {
			return "", fmt.Errorf("%s vient d'être modifié par quelqu'un d'autre : rien n'a été changé", f.path)
		}
		// On n'écrase un fichier déjà présent que s'il est lui-même un certificat ou une clé : jamais un
		// fichier de configuration, un script ou le magasin de confiance de la machine.
		if f.guard {
			if err := checkTrust(f.path, m.Leaf); err != nil {
				return "", err
			}
		}
		old := s.data
		if f.guard && s.link != "" { // le lien serait remplacé : ce qu'il désigne compte autant qu'un fichier
			if real, err := filepath.EvalSymlinks(f.path); err == nil {
				if err := checkTrust(real, m.Leaf); err != nil {
					return "", err
				}
				if old, err = readFile(real, maxConfSize); err != nil {
					return "", err
				}
			}
		}
		if f.guard && s.exists && isStore(old) {
			return "", fmt.Errorf("%s contient des autorités reconnues par cette machine : l'agent refuse d'y toucher", f.path)
		}
		if f.guard && s.exists && !isCertOrKey(old, f.bin) {
			return "", fmt.Errorf("%s existe déjà et n'est pas un certificat ni une clé : l'agent refuse de l'écraser", f.path)
		}
		undo, data = append(undo, s), append(data, f.data)
	}
	if len(site.edits) > 0 {
		if err := c.writeJournal(d.Kind, site, undo, data); err != nil {
			return "", err
		}
		defer os.Remove(c.journalPath())
	}
	env := []string{"CERT_NAME=" + b.Name, "CERT_FINGERPRINT=" + b.Fingerprint, "CERT_THUMBPRINT=" + pki.SHA1(m.Leaf),
		"CERT_DOMAINS=" + strings.Join(b.Domains, ",")}
	for i, f := range files {
		mode := os.FileMode(0o644)
		if f.secret {
			mode = 0o600
			if p["group"] != "" {
				mode = 0o640
			}
		}
		own := setOwner
		if own == nil && f.secret && site.box != nil { // la clé doit être lisible par le compte qui la charge dans le conteneur
			own = func(f *os.File) error { return f.Chown(site.box.uid, site.box.gid) }
		}
		if setOwner == nil && undo[i].exists && undo[i].link == "" {
			// Fichier déjà en place : on garde ses droits, sauf l'accès public à une clé.
			mode, own = undo[i].mode, undo[i].own
			if f.secret {
				mode &^= 0o027
			}
		}
		if err = f.in.replace(f.path, f.data, mode, own); err != nil {
			err = fmt.Errorf("écriture de %s : %w", f.path, err)
			break
		}
	}
	reloaded := false
	if err == nil && len(hook.Test) > 0 {
		if _, err = run(ctx, hook.Test, env...); err != nil {
			err = fmt.Errorf("configuration refusée par le service : %w", err)
		}
	}
	if err == nil && len(hook.Reload) > 0 {
		reloaded = true
		_, err = run(ctx, hook.Reload, env...)
	}
	if err == nil && p["verify"] != "" {
		err = verifyTLS(ctx, p["verify"], b.Fingerprint, b.Domains[0])
	}
	if err == nil {
		err = recheck(ctx, site.probes, b.Fingerprint)
	}
	if err == nil {
		msg := fmt.Sprintf("%d fichier(s) écrit(s)", len(files))
		if reloaded {
			msg += ", service rechargé"
		}
		if p["verify"] != "" {
			msg += ", certificat vérifié sur " + p["verify"]
		}
		if len(site.probes) > 0 {
			msg += ", site vérifié"
		}
		return msg, nil
	}

	// Retour arrière : les anciens fichiers, puis le rechargement si besoin.
	// Contexte neuf : le délai initial peut être épuisé.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancel()
	var bad []error
	for i, s := range slices.Backward(undo) {
		if _, conf := site.reads[s.path]; conf {
			if cur, e := s.in.snapshot(s.path); e == nil && !bytes.Equal(cur.data, s.data) && !bytes.Equal(cur.data, data[i]) && !cur.partial(data[i]) {
				bad = append(bad, fmt.Errorf("%s a été modifié entre-temps par quelqu'un d'autre", s.path))
				continue
			}
		}
		bad = append(bad, s.restore())
	}
	if reloaded || len(site.edits) > 0 { // sinon la configuration remise paraîtrait modifiée depuis le dernier rechargement
		_, e := run(rctx, hook.Reload, env...)
		bad = append(bad, e)
	}
	if reloaded && len(site.probes) > 0 && site.old != "" {
		bad = append(bad, recheck(rctx, site.probes, site.old))
	}
	if e := errors.Join(bad...); e != nil {
		return "", fmt.Errorf("%w. ATTENTION, le retour à l'ancien certificat a aussi échoué : %v", err, e)
	}
	return "", fmt.Errorf("%w. L'ancien certificat a été remis en place", err)
}

func (c *Config) hookFor(kind, name string) (Hook, error) {
	if name != "" {
		h, ok := c.Hooks[name]
		if !ok {
			return h, fmt.Errorf("l'action %q n'est pas définie dans agent.json sur ce serveur", name)
		}
		return h, nil
	}
	if kind == "files" || kind == "winstore" {
		return Hook{}, nil
	}
	return builtinHook(kind)
}

func first(names ...string) string {
	for _, n := range names {
		if p, err := exec.LookPath(n); err == nil {
			return p
		}
	}
	return ""
}
