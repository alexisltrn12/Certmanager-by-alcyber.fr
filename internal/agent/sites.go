package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"certmanager/internal/pki"
	"certmanager/internal/proto"
)

// Gestion d'un site existant : l'agent lit la configuration du service web, propose un changement, et ne
// l'applique que si un administrateur l'a accepté et que rien n'a bougé depuis.

// probe est une adresse et un nom à interroger, avec ce qui y répond.
type probe struct {
	addr, name string
	got        string // empreinte du certificat présenté
	http       bool   // le site répond en HTTP
}

// site est un groupe de blocs lu sur la machine, avec sa description pour le serveur.
type site struct {
	*group
	proto.Site
	probes []probe
}

// newPaths donne les nouveaux chemins à écrire dans la configuration, tels que le service les voit.
func (w *webConf) newPaths(s *site) map[string]string {
	return map[string]string{s.cert: w.seen(s.NewCert), s.key: w.seen(s.NewKey), s.chain: w.seen(s.NewChain)}
}

// seen traduit un chemin de la machine en chemin vu par le service.
func (w *webConf) seen(p string) string {
	if w.box == nil {
		return p
	}
	return w.box.inside(p)
}

// onHost traduit un chemin de la configuration en chemin de la machine.
func (w *webConf) onHost(p string) string {
	if w.box == nil || p == "" {
		return p
	}
	return w.box.onHost(p)
}

// loadPair relit un certificat et sa clé sur le disque.
func loadPair(cert, key, chain string) (*pki.Material, error) {
	b, err := readFile(cert, maxConfSize)
	if err != nil {
		return nil, err
	}
	if chain != "" {
		if more, err := readFile(chain, maxConfSize); err == nil {
			b = append(append(b, '\n'), more...)
		}
	}
	certs, err := pki.ParseCerts(b)
	if err != nil {
		return nil, err
	}
	kb, err := readFile(key, maxConfSize)
	if err != nil {
		return nil, err
	}
	k, err := pki.ParseKey(kb)
	if err != nil {
		return nil, err
	}
	return pki.Assemble(certs, k)
}

func keyType(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *ecdsa.PublicKey:
		return "ecdsa"
	case *rsa.PublicKey:
		if k.N.BitLen() > 3000 {
			return "rsa4096"
		}
	}
	return "rsa2048"
}

func covers(c *x509.Certificate, name string) bool { return pki.Covers(c, []string{name}) == nil }

var badName = regexp.MustCompile(`[^a-z0-9.-]+`)

// freeFiles choisit des noms de fichiers qui n'existent pas encore : rien n'est jamais écrasé.
func freeFiles(dir, name string) (string, bool) {
	name = strings.Trim(badName.ReplaceAllString(strings.Replace(name, "*.", "wildcard.", 1), "-"), ".-")
	if name = name[:min(len(name), 100)]; name == "" {
		name = "site"
	}
	for i := 1; i < 100; i++ {
		base := filepath.Join(dir, name)
		if i > 1 {
			base += fmt.Sprintf("-%d", i)
		}
		if !slices.ContainsFunc([]string{".crt", ".key", ".chain.crt"}, func(e string) bool { return exists(base + e) }) {
			return base, true
		}
	}
	return "", false
}

func exists(p string) bool { _, err := os.Lstat(p); return err == nil }

// describe complète un groupe : certificat actuel, noms, fichiers proposés et lignes à changer.
func (c *Config) describe(ctx context.Context, w *webConf, g *group) *site {
	s := &site{group: g, Site: proto.Site{Kind: w.kind, Names: []string{}, Listen: g.listen, Cert: g.cert, Key: g.key, Chain: g.chain}}
	if w.box != nil {
		s.Container, s.Listen = w.box.name, w.box.reach(g.listen)
		for _, p := range []*string{&s.Cert, &s.Key, &s.Chain} {
			if h := w.box.onHost(*p); *p != "" && h == "" {
				g.fail("%s est à l'intérieur du conteneur et serait perdu avec lui : montez ce fichier depuis la machine", *p)
				*p = w.box.label(*p)
			} else if *p != "" {
				*p = h
			}
		}
		if err := w.box.refusal(); err != nil {
			g.problem = err
		}
	}
	defer func() {
		if g.problem != nil {
			s.Problem, s.ID = g.problem.Error(), ""
		}
	}()
	m, err := loadPair(s.Cert, s.Key, s.Chain)
	if err != nil {
		s.Names = g.names
		g.fail("certificat ou clé illisible : %w", err)
		return s
	}
	s.DER, s.KeyType = m.Leaf.Raw, keyType(m.Leaf)
	for _, n := range g.names {
		if covers(m.Leaf, n) {
			s.Names = append(s.Names, n)
		} else {
			s.Extra = append(s.Extra, n)
		}
	}
	if len(s.Names) == 0 { // par exemple un certificat autosigné : les noms du site font foi
		s.Names, s.Extra = append(s.Names, g.names...), nil
	}
	if len(s.Names) == 0 || g.odd { // noms impossibles à comparer : rien de ce que couvre l'ancien ne doit être perdu
		for _, n := range m.Leaf.DNSNames {
			s.Names = add(s.Names, strings.ToLower(n))
		}
	}
	if names, err := pki.CleanDomains(s.Names); err != nil {
		g.fail("ce site n'a pas de nom de domaine utilisable")
	} else {
		s.Names = names
	}
	s.probes = probeAll(ctx, s.Listen, s.Names)
	want, alive := pki.SHA256(m.Leaf), 0
	for _, p := range s.probes {
		switch p.got {
		case want:
			alive++
		case "":
		default:
			g.fail("%s présente un autre certificat que celui du fichier pour %s : rechargez le service, puis relancez l'analyse", p.addr, p.name)
		}
	}
	if alive == 0 {
		g.fail("%w", errSilent)
	}
	dir := filepath.Join(w.root, "ssl")
	if w.box == nil {
		for _, e := range g.edits {
			if _, err := c.checkPath(e.d.file.real); err != nil {
				g.fail("%w", err)
			}
		}
	} else if dir, err = c.checkContainer(w.box, g); err != nil {
		g.fail("%w", err)
	}
	name := "site"
	if len(s.Names) > 0 {
		name = s.Names[0]
	}
	base, ok := freeFiles(dir, name)
	if !ok {
		g.fail("trop de fichiers portent déjà ce nom dans %s", dir)
	}
	if g.problem != nil {
		return s
	}
	s.NewCert, s.NewKey = base+".crt", base+".key"
	if g.chain != "" {
		s.NewChain = base + ".chain.crt"
	}
	to := w.newPaths(s)
	for _, e := range g.edits {
		if !safePath.MatchString(to[e.path]) || !safePath.MatchString(s.NewCert) {
			g.fail("le chemin du certificat contient des caractères inhabituels")
			return s
		}
	}
	files, after := change(g.edits, to)
	h := sha256.New()
	for _, f := range files {
		s.Edits = append(s.Edits, diff(f, after[f])...)
		fmt.Fprintf(h, "%s\x00%x\x00", f.real, sha256.Sum256(f.data))
	}
	if s.Container != "" {
		fmt.Fprintf(h, "%s\x00", s.Container)
	}
	b, _ := json.Marshal([]any{s.Site.Kind, s.Site.Names, g.listen, s.Site.Cert, s.Site.Key, s.Site.Chain, s.NewCert, s.NewKey, s.NewChain, s.Edits, want})
	h.Write(b)
	s.ID = hex.EncodeToString(h.Sum(nil))[:32]
	return s
}

// checkContainer choisit le dossier du nouveau certificat, et vérifie que tout peut être écrit sur la machine.
func (c *Config) checkContainer(b *container, g *group) (string, error) {
	if err := b.checkEdits(g.edits); err != nil {
		return "", err
	}
	dir, err := b.certDir(g.cert)
	if err != nil {
		return "", err
	}
	var closed []string
	need := func(d string) {
		if _, err := c.checkPath(filepath.Join(d, "x")); err != nil {
			closed = add(closed, shellQuote(d))
		}
	}
	for _, e := range g.edits {
		need(filepath.Dir(e.d.file.real))
	}
	if exists(dir) {
		need(dir)
	} else {
		need(filepath.Dir(dir))
	}
	if len(closed) > 0 {
		return "", fmt.Errorf("l'agent n'a pas le droit d'écrire dans ces dossiers de la machine. Pour l'autoriser, lancez-y : sudo certagent allow %s", strings.Join(closed, " "))
	}
	return dir, nil
}

func shellQuote(p string) string {
	if safePath.MatchString(p) {
		return p
	}
	return "'" + strings.ReplaceAll(p, "'", `'\''`) + "'"
}

// diff donne les lignes changées. Seuls des chemins sans retour à la ligne changent : les numéros restent les mêmes.
func diff(f *confFile, after []byte) (out []proto.Edit) {
	a, b := bytes.Split(f.data, []byte("\n")), bytes.Split(after, []byte("\n"))
	for i := range min(len(a), len(b)) {
		if !bytes.Equal(a[i], b[i]) {
			out = append(out, proto.Edit{File: f.real, Line: i + 1, Before: strings.TrimSpace(string(a[i])), After: strings.TrimSpace(string(b[i]))})
		}
	}
	return
}

// sites décrit tous les certificats servis par un service web.
func (c *Config) sites(ctx context.Context, w *webConf) []*site {
	gs := w.groups()
	out := make([]*site, 0, len(gs))
	for _, g := range gs {
		if len(g.listen) == 0 || len(out) == proto.MaxSites {
			continue
		}
		out = append(out, c.describe(ctx, w, g))
	}
	return out
}

// ---- Interroger un site ----

func probeAll(ctx context.Context, addrs, names []string) []probe {
	var out []probe
	for _, a := range addrs {
		for _, n := range names {
			out = append(out, probe{addr: a, name: n})
		}
	}
	parallel(len(out), func(i int) {
		p := &out[i]
		if fp, err := servedFingerprint(ctx, p.addr, sni(p.name)); err == nil {
			p.got, p.http = fp, answers(ctx, p.addr, p.name)
		}
	})
	return out
}

func parallel(n int, fn func(int)) {
	slots := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		slots <- struct{}{}
		go func() { defer wg.Done(); fn(i); <-slots }()
	}
	wg.Wait()
}

// sni donne le nom à annoncer ; pour *.exemple.fr, n'importe quel nom de ce domaine.
func sni(name string) string {
	if strings.HasPrefix(name, "*.") {
		return "x" + name[1:]
	}
	if net.ParseIP(name) != nil {
		return ""
	}
	return name
}

// answers dit si le site répond en HTTP, quel que soit le code. Le certificat est contrôlé à part.
func answers(ctx context.Context, addr, name string) bool {
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: &tls.Config{ServerName: sni(name), InsecureSkipVerify: true}}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	host := sni(name)
	if host == "" {
		host = name
	}
	fmt.Fprintf(conn, "HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Certmanager\r\nConnection: close\r\n\r\n", host)
	b := make([]byte, 5)
	_, err = readFull(conn, b)
	return err == nil && string(b) == "HTTP/"
}

func readFull(c net.Conn, b []byte) (n int, err error) {
	for n < len(b) && err == nil {
		var k int
		k, err = c.Read(b[n:])
		n += k
	}
	if n == len(b) {
		err = nil
	}
	return
}

// recheck exige que chaque adresse présente le certificat voulu, et réponde encore si elle répondait.
func recheck(ctx context.Context, before []probe, want string) error {
	errs := make([]error, len(before))
	parallel(len(before), func(i int) {
		p := before[i]
		if errs[i] = verifyWithin(ctx, p.addr, want, p.name, 3); errs[i] != nil {
			errs[i] = fmt.Errorf("%s : %w", p.name, errs[i])
			return
		}
		for try := 0; p.http; try++ {
			if answers(ctx, p.addr, p.name) {
				return
			}
			if try == 4 {
				errs[i] = fmt.Errorf("%s ne répond plus sur %s", p.name, p.addr)
				return
			}
			time.Sleep(time.Second)
		}
	})
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// ---- Appliquer ----

// siteChange est ce qu'il faut faire en plus d'écrire les fichiers du certificat.
type siteChange struct {
	edits  map[string][]byte // fichier de configuration -> nouveau contenu
	reads  map[string][]byte // contenu lu, à retrouver intact juste avant d'écrire
	probes []probe
	old    string // empreinte servie avant

	mkdir   string // dossier créé pour les certificats
	mkdirIn *mount

	box  *container // service en conteneur
	hook Hook
}

var errSilent = errors.New("ce site ne répond pas en TLS depuis cette machine : le résultat ne pourrait pas être vérifié")

// watch retient les adresses à contrôler après le changement : celles qui présentent le certificat à remplacer.
// Avec lenient, un nom ajouté au site depuis l'installation ne bloque pas le renouvellement.
func (x *siteChange) watch(s *site, m *pki.Material, lenient bool) {
	if len(s.DER) > 0 {
		sum := sha256.Sum256(s.DER)
		x.old = hex.EncodeToString(sum[:])
	}
	for _, p := range s.probes {
		if p.got != "" && (p.got == x.old || x.old == "") && (!lenient || covers(m.Leaf, p.name)) {
			x.probes = append(x.probes, p)
		}
	}
}

// firstTime dit si le site n'est pas encore géré : ses fichiers n'existent que si l'installation a réussi.
func firstTime(p map[string]string) bool {
	return p["site_id"] != "" && p["undo"] == "" && !exists(p["cert_path"])
}

func trusted(m *pki.Material) bool {
	pool := x509.NewCertPool()
	for _, c := range m.Chain {
		pool.AddCert(c)
	}
	_, err := m.Leaf.Verify(x509.VerifyOptions{Intermediates: pool})
	return err == nil
}

// prepareSite relit la configuration et prépare le changement. Rien n'est encore modifié.
func (c *Config) prepareSite(ctx context.Context, d proto.Deployment, m *pki.Material) (_ *siteChange, err error) {
	p := d.Params
	first, undo := firstTime(p), p["undo"] != ""
	var box *container
	if p["container"] != "" {
		if box, err = findContainer(ctx, d.Kind, p["container"]); err != nil {
			return nil, err
		}
		defer func() {
			if err != nil {
				box.close()
			}
		}()
	}
	w, err := c.readWeb(ctx, d.Kind, first || undo, box)
	if err != nil {
		if first || undo {
			return nil, err
		}
		// Un renouvellement ne doit pas dépendre d'une configuration devenue difficile à lire.
		if box != nil {
			hook, err := containerHook(box, d.Kind)
			return &siteChange{box: box, hook: hook}, err
		}
		return &siteChange{}, nil
	}
	find := func(cert string) *site {
		for _, g := range w.groups() {
			if cert != "" && w.onHost(g.cert) == cert && len(g.listen) > 0 {
				return c.describe(ctx, w, g)
			}
		}
		return nil
	}
	if !first && !undo {
		s := find(p["cert_path"])
		if s == nil {
			return nil, errors.New("la configuration n'utilise plus ce certificat : si c'est voulu, retirez ce déploiement")
		}
		if s.DER == nil { // fichier abîmé : le renouvellement va le réparer
			s.probes = probeAll(ctx, s.Listen, s.names)
		}
		out := &siteChange{box: box, hook: w.hook}
		out.watch(s, m, true)
		if len(out.probes) == 0 {
			return nil, errSilent
		}
		return out, nil
	}

	var s *site
	var to map[string]string
	if undo {
		if s = find(p["cert_path"]); s == nil {
			return nil, errors.New("la configuration n'utilise plus ce certificat : si c'est voulu, retirez ce déploiement")
		}
		to = map[string]string{}
		used := map[string]bool{}
		for _, e := range s.edits {
			for _, k := range []string{"cert", "key", "chain"} {
				if p[k+"_path"] != "" && w.onHost(e.path) == p[k+"_path"] {
					to[e.path], used[k] = w.seen(p["old_"+k]), true
				}
			}
			if !safePath.MatchString(to[e.path]) {
				return nil, errors.New("la configuration a été modifiée depuis l'installation : le retour doit se faire à la main")
			}
		}
		// Ces fichiers seront effacés : ils doivent être ceux que ce site utilise.
		for _, k := range []string{"cert", "key", "chain"} {
			if p[k+"_path"] != "" && !used[k] {
				return nil, fmt.Errorf("%s n'est pas utilisé par ce site", p[k+"_path"])
			}
		}
	} else {
		if s = find(p["old_cert"]); s == nil {
			return nil, errors.New("ce site n'est plus dans la configuration : relancez l'analyse")
		}
		to = w.newPaths(s)
	}
	if s.problem != nil {
		return nil, s.problem
	}
	if !undo {
		// L'agent choisit lui-même les chemins : ceux du serveur doivent être identiques.
		if s.ID != p["site_id"] || s.NewCert != p["cert_path"] || s.NewKey != p["key_path"] || s.NewChain != p["chain_path"] {
			return nil, errors.New("la configuration a changé depuis votre accord : relancez l'analyse et vérifiez la nouvelle proposition")
		}
		if err := pki.Covers(m.Leaf, s.Names); err != nil {
			return nil, err
		}
		if old, err := loadPair(s.Cert, s.Key, s.Chain); err == nil && trusted(old) && !trusted(m) {
			return nil, errors.New("le certificat actuel est reconnu par cette machine, et le nouveau ne le serait pas : vérifiez sa source")
		}
	}
	if now := time.Now(); now.Before(m.Leaf.NotBefore) || now.After(m.Leaf.NotAfter) {
		return nil, errors.New("ce certificat n'est pas valable aujourd'hui")
	}
	out := &siteChange{edits: map[string][]byte{}, reads: map[string][]byte{}, box: box, hook: w.hook}
	files, after := change(s.edits, to)
	for _, f := range files {
		out.edits[f.real], out.reads[f.real] = after[f], f.data
	}
	if out.watch(s, m, false); len(out.probes) == 0 {
		return nil, errSilent
	}
	if dir := filepath.Dir(p["cert_path"]); !undo && !exists(dir) {
		if _, err := c.checkPath(dir); err != nil {
			return nil, err
		}
		if box != nil {
			if out.mkdirIn, err = box.mountFor(dir); err != nil {
				return nil, err
			}
		}
		if err := out.mkdirIn.mkdir(dir); err != nil {
			return nil, err
		}
		out.mkdir = dir
	}
	return out, nil
}

// oldPair relit l'ancien certificat du site, qu'un retour en arrière remettrait en service.
func oldPair(p map[string]string) (*pki.Material, error) {
	if c := p["old_chain"]; c != "" {
		if _, err := os.Stat(c); err != nil {
			return nil, err
		}
	}
	return loadPair(p["old_cert"], p["old_key"], p["old_chain"])
}

// undoSite remet l'ancien certificat en service, puis efface les fichiers devenus inutiles.
func (c *Config) undoSite(ctx context.Context, d proto.Deployment) (string, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Minute)
	defer cancel()
	p := d.Params
	if p["site_id"] == "" {
		return "", errors.New("retour en arrière refusé : ce n'est pas un site géré")
	}
	if !exists(p["cert_path"]) {
		return "rien à remettre : le site n'avait pas été modifié", nil
	}
	m, err := oldPair(p)
	if err != nil {
		return "", fmt.Errorf("l'ancien certificat n'est plus disponible : %w", err)
	}
	b := &proto.Bundle{Fingerprint: pki.SHA256(m.Leaf), Domains: append(slices.Clone(m.Leaf.DNSNames), m.Leaf.Subject.CommonName), Name: p["site_name"]}
	msg, err := c.applyFiles(ctx, d, b, m)
	if err != nil {
		return "", err
	}
	var box *container
	if p["container"] != "" {
		if box, err = findContainer(ctx, d.Kind, p["container"]); err != nil {
			return msg, nil // les fichiers restent : ils ne gênent pas
		}
		defer box.close()
	}
	for _, k := range []string{"key_path", "cert_path", "chain_path"} {
		f, err := c.checkPath(p[k])
		if p[k] == "" || err != nil {
			continue
		}
		var in *mount
		if box != nil {
			if in, err = box.mountFor(p[k]); err != nil {
				continue
			}
			f = p[k]
		}
		if s, err := in.snapshot(f); err != nil || !s.exists || s.link != "" || !isCertOrKey(s.data, false) || isStore(s.data) {
			continue // jamais autre chose qu'un certificat ou une clé
		}
		in.remove(f)
	}
	return msg, nil
}

// ---- Reprise après un arrêt brutal ----

// Le journal garde les fichiers d'origine le temps d'un changement de configuration. S'il existe encore au
// démarrage, la machine s'est arrêtée au milieu : tout est remis comme avant.

type journal struct {
	Kind  string        `json:"kind"`
	Files []journalFile `json:"files"`

	Container string `json:"container,omitempty"`
	Hook      *Hook  `json:"hook,omitempty"` // dans un conteneur
}

type journalFile struct {
	Path   string      `json:"path"`
	Exists bool        `json:"exists"`
	Mode   os.FileMode `json:"mode"`
	Data   []byte      `json:"data"`
	New    []byte      `json:"new"` // empreinte du contenu écrit

	In   *mount `json:"in,omitempty"`
	Full []byte `json:"full,omitempty"` // contenu voulu d'un fichier monté seul : lui peut rester à moitié écrit
}

func (c *Config) journalPath() string { return filepath.Join(c.dir, "changement.json") }

func (c *Config) writeJournal(kind string, site *siteChange, undo []saved, data [][]byte) error {
	j := journal{Kind: kind}
	if site.box != nil {
		j.Container, j.Hook = site.box.name, &site.hook
	}
	for i, s := range undo {
		sum := sha256.Sum256(data[i])
		f := journalFile{Path: s.path, Exists: s.exists, Mode: s.mode, Data: s.data, New: sum[:], In: s.in}
		if s.in != nil && s.in.File {
			f.Full = data[i]
		}
		j.Files = append(j.Files, f)
	}
	return saveJSON(c.journalPath(), j)
}

var errStopped = errors.New("conteneur arrêté")

// partial : un fichier monté seul est écrit sur place, et un arrêt brutal peut le laisser incomplet.
func (s saved) partial(want []byte) bool {
	return s.in != nil && s.in.File && len(s.data) < len(want) && bytes.HasPrefix(want, s.data)
}

func (c *Config) recoverSite(ctx context.Context) error {
	b, err := os.ReadFile(c.journalPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var j journal
	if err == nil {
		err = json.Unmarshal(b, &j)
	}
	if err != nil {
		return err
	}
	var errs []error
	for _, f := range j.Files {
		cur, err := f.In.snapshot(f.Path)
		sum := sha256.Sum256(cur.data)
		switch {
		case err != nil:
			errs = append(errs, err)
		case !cur.exists && !f.Exists, cur.exists && !bytes.Equal(sum[:], f.New) && !cur.partial(f.Full): // pas encore écrit, ou modifié depuis par quelqu'un
		case !f.Exists:
			errs = append(errs, f.In.remove(f.Path))
		default:
			errs = append(errs, f.In.replace(f.Path, f.Data, f.Mode, cur.own))
		}
	}
	var hook Hook
	if j.Container != "" && j.Hook != nil {
		hook = *j.Hook
		if !containerRunning(ctx, j.Container) { // il lira les fichiers remis en démarrant
			hook, err = Hook{}, errStopped
		}
	} else {
		hook, err = builtinHook(j.Kind)
	}
	if err == nil {
		if _, err = run(ctx, hook.Test); err == nil {
			_, err = run(ctx, hook.Reload)
		}
	}
	if !errors.Is(err, errStopped) {
		errs = append(errs, err)
	}
	time.Sleep(3 * time.Second) // les anciens processus s'arrêtent avant que la configuration soit relue
	if errs = append(errs, os.Remove(c.journalPath())); errors.Join(errs...) != nil {
		return errors.Join(errs...)
	}
	return nil
}
