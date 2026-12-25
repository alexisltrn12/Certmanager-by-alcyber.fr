package agent

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Lecture de la configuration de Nginx et d'Apache, pour trouver quel fichier de certificat sert à quel site.
// Dans le doute, on refuse : un site mal compris ne doit jamais être modifié.

const (
	maxConfFiles = 2000
	maxConfSize  = 4 << 20
)

type confFile struct {
	path string // tel que le service l'ouvre
	real string // liens symboliques suivis : c'est ce fichier qui est modifié
	data []byte

	// Dans un conteneur : chemin une fois les liens suivis, et si ce fichier vient bien de la machine.
	inner         string
	onHost, stale bool

	notes string // commentaires, pour reconnaître les outils qui réécrivent la configuration
}

// arg est un mot de la configuration, avec sa place exacte dans le fichier (guillemets compris).
type arg struct {
	val        string
	start, end int
}

type directive struct {
	name  string
	args  []arg
	file  *confFile
	pos   int
	block []*directive
}

func (d *directive) one() string {
	if len(d.args) != 1 {
		return ""
	}
	return d.args[0].val
}

type webConf struct {
	kind  string     // nginx ou apache
	box   *container // nil pour un service installé sur la machine
	hook  Hook       // dans un conteneur, comment tester et recharger
	root  string     // dossier des chemins relatifs
	files []*confFile
	dirs  map[string]bool // dossiers lus par un motif comme sites-enabled/*
	tree  []*directive
	depth int

	modules map[string]bool // Apache
	defines map[string]bool
	off     int // sections désactivées ouvertes : leurs « Include » ne sont pas lus
}

var errUnusual = errors.New("configuration inhabituelle, que Certmanager ne sait pas lire avec certitude")

func (w *webConf) open(path string) (*confFile, error) {
	if len(w.files) >= maxConfFiles || w.depth > 20 {
		return nil, errUnusual
	}
	read := readConf
	if w.box != nil {
		read = w.box.read
	}
	f, err := read(path)
	if errors.Is(err, errUnusual) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("fichier de configuration illisible : %w", err)
	}
	w.files = append(w.files, f)
	return f, nil
}

func readConf(path string) (*confFile, error) {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, err
	}
	b, err := readFile(real, maxConfSize)
	return &confFile{path: path, real: real, data: b}, err
}

// readFile ouvre sans attendre : un tube nommé (FIFO) à la place du fichier bloquerait l'agent pour toujours.
func readFile(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|openNow, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readRegular(f, limit)
}

func readRegular(f *os.File, limit int64) ([]byte, error) {
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > limit {
		return nil, errUnusual
	}
	return io.ReadAll(io.LimitReader(f, limit))
}

func (w *webConf) stat(p string) (os.FileInfo, error) {
	if w.box != nil {
		return w.box.stat(p)
	}
	return os.Stat(p)
}

func (w *webConf) abs(p string) string {
	if !filepath.IsAbs(p) {
		p = filepath.Join(w.root, p)
	}
	return filepath.Clean(p)
}

func (w *webConf) glob(pattern string) ([]string, error) {
	pattern = w.abs(pattern)
	if !strings.ContainsAny(pattern, "*?[") {
		return []string{pattern}, nil
	}
	find := filepath.Glob
	if w.box != nil {
		find = w.box.glob
	}
	list, err := find(pattern)
	if err != nil {
		return nil, errUnusual
	}
	if dir := filepath.Dir(pattern); !strings.ContainsAny(dir, "*?[") {
		w.dirs[dir] = true
	}
	return list, nil
}

// ---- Nginx ----

func readNginx(box *container, main string) (*webConf, error) {
	w := &webConf{kind: "nginx", box: box, root: filepath.Dir(main), dirs: map[string]bool{}}
	var err error
	w.tree, err = w.nginxFile(main)
	return w, err
}

func (w *webConf) nginxFile(path string) ([]*directive, error) {
	f, err := w.open(path)
	if err != nil {
		return nil, err
	}
	w.depth++
	defer func() { w.depth-- }()
	i := 0
	return w.nginxBlock(f, &i, false)
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }

// nginxBlock suit les règles de lecture de Nginx (ngx_conf_read_token).
func (w *webConf) nginxBlock(f *confFile, i *int, inner bool) ([]*directive, error) {
	var out []*directive
	var words []arg
	b := f.data
	for *i < len(b) {
		c := b[*i]
		switch {
		case isSpace(c):
			*i++
			continue
		case c == '#':
			end := bytes.IndexByte(b[*i:], '\n')
			if end < 0 {
				end = len(b) - *i
			}
			f.notes += string(b[*i:*i+end]) + "\n"
			*i += end
			continue
		case c == '}':
			if !inner || len(words) > 0 {
				return nil, errUnusual
			}
			*i++
			return out, nil
		case c == ';' || c == '{':
			*i++
			if len(words) == 0 {
				return nil, errUnusual
			}
			d := &directive{name: words[0].val, args: words[1:], file: f, pos: words[0].start}
			words = nil
			if c == '{' {
				if strings.HasSuffix(d.name, "_by_lua_block") { // du code Lua, pas de la configuration
					return nil, errUnusual
				}
				var err error
				if d.block, err = w.nginxBlock(f, i, true); err != nil {
					return nil, err
				}
			} else if d.name == "include" {
				list, err := w.glob(d.one())
				if err != nil || d.one() == "" {
					return nil, errUnusual
				}
				for _, p := range list {
					sub, err := w.nginxFile(p)
					if err != nil {
						return nil, err
					}
					out = append(out, sub...)
				}
				continue
			}
			out = append(out, d)
			continue
		}
		a, err := nginxWord(b, i)
		if err != nil {
			return nil, err
		}
		words = append(words, a)
	}
	if inner || len(words) > 0 {
		return nil, errUnusual
	}
	return out, nil
}

func nginxWord(b []byte, i *int) (arg, error) {
	a := arg{start: *i}
	var v []byte
	if q := b[*i]; q == '"' || q == '\'' {
		for *i++; *i < len(b) && b[*i] != q; *i++ {
			if b[*i] == '\\' && *i+1 < len(b) {
				*i++
			}
			v = append(v, b[*i])
		}
		if *i++; *i >= len(b) || !isSpace(b[*i]) && !strings.ContainsRune(";{)", rune(b[*i])) {
			return a, errUnusual
		}
	} else {
		for *i < len(b) && !isSpace(b[*i]) && b[*i] != ';' && (b[*i] != '{' || v != nil && v[len(v)-1] == '$') {
			if b[*i] == '\\' && *i+1 < len(b) {
				v = append(v, '\\')
				*i++
			}
			v = append(v, b[*i])
			*i++
		}
	}
	a.val, a.end = string(v), *i
	return a, nil
}

// ---- Apache ----

func readApache(box *container, root, main string, modules, defines map[string]bool) (*webConf, error) {
	w := &webConf{kind: "apache", box: box, root: root, dirs: map[string]bool{}, modules: modules, defines: defines}
	var err error
	w.tree, err = w.apacheFile(main)
	return w, err
}

func (w *webConf) apacheFile(path string) ([]*directive, error) {
	f, err := w.open(path)
	if err != nil {
		return nil, err
	}
	w.depth++
	defer func() { w.depth-- }()
	i := 0
	return w.apacheBlock(f, &i, "")
}

// enabled dit si une section conditionnelle est active ; sure vaut false si on ne sait pas l'évaluer.
func (w *webConf) enabled(section, cond string) (on, sure bool) {
	name, not := strings.CutPrefix(cond, "!")
	if section == "ifdefine" {
		return w.defines[name] != not, true
	}
	if section != "ifmodule" {
		return true, false
	}
	if m, ok := strings.CutPrefix(name, "mod_"); ok && strings.HasSuffix(m, ".c") {
		name = strings.TrimSuffix(m, ".c") + "_module"
	}
	if !strings.HasSuffix(name, "_module") {
		return true, false
	}
	return w.modules[name] != not, true
}

var apacheMatters = []string{"virtualhost", "sslcertificatefile", "sslcertificatekeyfile", "sslcertificatechainfile", "sslengine", "servername", "serveralias", "use", "macro"}

func matters(ds []*directive) bool {
	return slices.ContainsFunc(ds, func(d *directive) bool { return slices.Contains(apacheMatters, d.name) || matters(d.block) })
}

func (w *webConf) apacheBlock(f *confFile, i *int, section string) ([]*directive, error) {
	var out []*directive
	b := f.data
	for *i < len(b) {
		if isSpace(b[*i]) {
			*i++
			continue
		}
		pos, end := *i, *i
		for end < len(b) && (b[end] != '\n' || continued(b, end)) {
			end++
		}
		line := b[pos:end]
		*i = end
		if line[0] == '#' {
			f.notes += string(line) + "\n"
			continue
		}
		tag := line[0] == '<'
		if tag {
			gt := bytes.LastIndexByte(line, '>')
			if gt < 0 {
				return nil, errUnusual
			}
			end = pos + gt
			pos++
		}
		words, err := apacheWords(b, pos, end)
		if err != nil || len(words) == 0 {
			return nil, errUnusual
		}
		d := &directive{name: strings.ToLower(words[0].val), args: words[1:], file: f, pos: words[0].start}
		if name, closing := strings.CutPrefix(d.name, "/"); tag && closing {
			if name != section {
				return nil, errUnusual
			}
			return out, nil
		}
		if tag {
			on, sure := true, true
			if strings.HasPrefix(d.name, "if") && d.name != "if" {
				on, sure = w.enabled(d.name, d.one())
			}
			if !on {
				w.off++
			}
			d.block, err = w.apacheBlock(f, i, d.name)
			if !on {
				w.off--
			}
			if err != nil {
				return nil, err
			}
			switch d.name {
			case "ifmodule", "ifdefine", "ifversion", "iffile", "ifdirective", "ifsection":
				if !sure && matters(d.block) {
					return nil, errUnusual
				}
				if on {
					out = append(out, d.block...)
				}
				continue
			case "macro":
				return nil, errUnusual
			}
		}
		if d.name == "include" || d.name == "includeoptional" {
			if w.off > 0 {
				continue
			}
			if d.one() == "" || strings.Contains(d.one(), "$") {
				return nil, errUnusual
			}
			list, err := w.glob(d.one())
			if err != nil {
				return nil, err
			}
			for _, p := range list {
				if _, err := w.stat(p); err != nil && d.name == "includeoptional" {
					continue
				}
				if st, err := w.stat(p); err == nil && st.IsDir() {
					return nil, errUnusual
				}
				sub, err := w.apacheFile(p)
				if err != nil {
					return nil, err
				}
				out = append(out, sub...)
			}
			continue
		}
		out = append(out, d)
	}
	if section != "" {
		return nil, errUnusual
	}
	return out, nil
}

// continued : la fin de ligne en position i est annulée par « \ ».
func continued(b []byte, i int) bool {
	if i > 0 && b[i-1] == '\r' {
		i--
	}
	return i > 0 && b[i-1] == '\\'
}

func apacheWords(b []byte, i, end int) ([]arg, error) {
	var out []arg
	for i < end {
		if isSpace(b[i]) || b[i] == '\\' && i+1 < end && (b[i+1] == '\n' || b[i+1] == '\r') {
			i++
			continue
		}
		a := arg{start: i}
		var v []byte
		if q := b[i]; q == '"' || q == '\'' {
			for i++; i < end && b[i] != q; i++ {
				if b[i] == '\\' && i+1 < end && (b[i+1] == q || b[i+1] == '\\') {
					i++
				}
				v = append(v, b[i])
			}
			if i++; i > end {
				return nil, errUnusual
			}
		} else {
			for i < end && !isSpace(b[i]) && !(b[i] == '\\' && i+1 < end && (b[i+1] == '\n' || b[i+1] == '\r')) {
				v = append(v, b[i])
				i++
			}
		}
		a.val, a.end = string(v), i
		out = append(out, a)
	}
	return out, nil
}

// ---- Sites ----

// vhost est un bloc « server » de Nginx ou « VirtualHost » d'Apache.
type vhost struct {
	names  []string // en minuscules
	listen []string // adresses à interroger, sous la forme hôte:port
	odd    bool     // un nom que l'on ne sait pas comparer à un certificat (expression régulière, variable)

	certs, keys, chains []setting
}

// setting est une directive qui désigne un fichier de certificat ou de clé.
type setting struct {
	path string
	d    *directive
}

// group réunit tous les sites qui partagent le même fichier de certificat : ils changent ensemble.
type group struct {
	cert, key, chain string
	names            []string
	odd              bool
	listen           []string
	edits            []setting // toutes les directives à changer
	problem          error
}

func add[T comparable](list []T, x T) []T {
	if slices.Contains(list, x) {
		return list
	}
	return append(list, x)
}

func (w *webConf) settings(ds []*directive, names ...string) (out []setting) {
	for _, d := range ds {
		if slices.Contains(names, d.name) {
			p := d.one()
			if !strings.ContainsAny(p, "$%") && !regexp.MustCompile(`^\w+:`).MatchString(p) { // variable, data:, engine:…
				p = w.abs(p)
			}
			out = append(out, setting{p, d})
		}
	}
	return
}

// own renvoie les réglages du bloc, sinon ceux dont il hérite.
func own(mine, inherited []setting) []setting {
	if len(mine) > 0 {
		return mine
	}
	return inherited
}

func (w *webConf) vhosts() []vhost {
	if w.kind == "apache" {
		return w.apacheVhosts()
	}
	var out []vhost
	for _, http := range w.tree {
		if http.name != "http" {
			continue
		}
		certs, keys := w.settings(http.block, "ssl_certificate"), w.settings(http.block, "ssl_certificate_key")
		for _, srv := range http.block {
			if srv.name != "server" {
				continue
			}
			v := vhost{certs: own(w.settings(srv.block, "ssl_certificate"), certs), keys: own(w.settings(srv.block, "ssl_certificate_key"), keys)}
			legacy := slices.ContainsFunc(append(slices.Clone(http.block), srv.block...), func(d *directive) bool { return d.name == "ssl" && d.one() == "on" })
			for _, d := range srv.block {
				switch d.name {
				case "server_name":
					for _, a := range d.args {
						n := strings.ToLower(a.val)
						switch {
						case n == "" || n == "_":
						case strings.HasPrefix(n, "~") || strings.Contains(n, "$") || strings.HasSuffix(n, "*"):
							v.odd = true
						case strings.HasPrefix(n, "."):
							v.names = add(add(v.names, n[1:]), "*"+n)
						default:
							v.names = add(v.names, n)
						}
					}
				case "listen":
					if len(d.args) == 0 || !legacy && !slices.ContainsFunc(d.args[1:], func(a arg) bool { return a.val == "ssl" }) {
						continue
					}
					if t := target(d.args[0].val, "80"); t != "" {
						v.listen = add(v.listen, t)
					}
				}
			}
			out = append(out, v)
		}
	}
	return out
}

func (w *webConf) apacheVhosts() []vhost {
	crt, key, chain := "sslcertificatefile", "sslcertificatekeyfile", "sslcertificatechainfile"
	top := vhost{certs: w.settings(w.tree, crt), keys: w.settings(w.tree, key), chains: w.settings(w.tree, chain)}
	engine := func(ds []*directive, def string) string {
		for _, d := range ds {
			if d.name == "sslengine" {
				def = strings.ToLower(d.one())
			}
		}
		return def
	}
	main := engine(w.tree, "")
	var out []vhost
	for _, d := range w.tree {
		if d.name != "virtualhost" {
			continue
		}
		v := vhost{certs: own(w.settings(d.block, crt), top.certs), keys: own(w.settings(d.block, key), top.keys), chains: own(w.settings(d.block, chain), top.chains)}
		for _, x := range d.block {
			if x.name != "servername" && x.name != "serveralias" {
				continue
			}
			for _, a := range x.args {
				n := strings.ToLower(a.val)
				if x.name == "servername" {
					if _, rest, ok := strings.Cut(n, "://"); ok {
						n = rest
					}
					if i := strings.LastIndexByte(n, ':'); i > 0 && !strings.Contains(n, "]") {
						n = n[:i]
					}
				}
				if strings.ContainsAny(n, "?$") || strings.Contains(strings.TrimPrefix(n, "*."), "*") {
					v.odd = true
				} else if n != "" {
					v.names = add(v.names, n)
				}
			}
		}
		if e := engine(d.block, main); e == "on" || e == "optional" {
			for _, a := range d.args {
				if t := target(strings.Replace(a.val, "_default_", "*", 1), "443"); t != "" {
					v.listen = add(v.listen, t)
				}
			}
		}
		out = append(out, v)
	}
	return out
}

// target donne l'adresse où interroger un site depuis cette machine ; vide pour une socket Unix.
func target(listen, port string) string {
	host := listen
	if strings.HasPrefix(listen, "unix:") || strings.Contains(listen, "$") {
		return ""
	}
	if i := strings.LastIndexByte(listen, ':'); i >= 0 && !strings.HasSuffix(listen, "]") {
		host, port = listen[:i], listen[i+1:]
	} else if regexp.MustCompile(`^\d+$`).MatchString(listen) {
		host, port = "", listen
	}
	if !regexp.MustCompile(`^\d+$`).MatchString(port) {
		return ""
	}
	switch host {
	case "", "*", "0.0.0.0":
		host = "127.0.0.1"
	case "[::]":
		host = "[::1]"
	}
	return host + ":" + port
}

var (
	safePath = regexp.MustCompile(`^/[A-Za-z0-9._/@+-]+$`)
	rewriter = regexp.MustCompile(`(?i)ansible|puppet|\bchef\b|saltstack|managed by salt|cfengine|plesk|cpanel|ispconfig|hestia|vesta|yunohost|cloudpanel|virtualmin|do not (edit|modify)|don't edit|generated by|auto-?generated|automatically generated|ne pas (modifier|éditer)|généré (par|automatiquement)`)
)

func (w *webConf) groups() []*group {
	var out []*group
	index := map[string]*group{}
	for _, v := range w.vhosts() {
		for _, c := range v.certs {
			g := index[c.path]
			if g == nil {
				g = &group{cert: c.path}
				index[c.path] = g
				out = append(out, g)
			}
			g.edits = add(g.edits, c)
			if len(v.listen) > 0 { // un bloc sans TLS n'utilise pas le certificat dont il hérite
				g.odd = g.odd || v.odd
				for _, n := range v.names {
					g.names = add(g.names, n)
				}
			}
			for _, l := range v.listen {
				g.listen = add(g.listen, l)
			}
			switch {
			case len(v.certs) > 1:
				g.fail("ce site utilise deux certificats à la fois (RSA et ECDSA)")
			case len(v.keys) != 1:
				g.fail("la clé privée n'est pas dans un fichier séparé")
			case g.key != "" && g.key != v.keys[0].path, len(v.chains) > 1, len(v.chains) == 1 && g.chain != "" && g.chain != v.chains[0].path:
				g.fail("plusieurs clés ou chaînes différentes sont associées à ce certificat")
			default:
				g.key, g.edits = v.keys[0].path, add(g.edits, v.keys[0])
				if len(v.chains) == 1 {
					g.chain, g.edits = v.chains[0].path, add(g.edits, v.chains[0])
				}
			}
		}
	}
	// Une directive partagée avec un autre certificat ne peut pas être changée pour un seul d'entre eux.
	used := map[*directive]int{}
	for _, g := range out {
		for _, e := range g.edits {
			used[e.d]++
		}
	}
	for _, g := range out {
		for _, e := range g.edits {
			switch {
			case strings.ContainsAny(e.path, "$%"):
				g.fail("le chemin du certificat contient une variable")
			case !safePath.MatchString(e.path) || len(e.d.args) != 1:
				g.fail("le chemin du certificat contient des caractères inhabituels")
			case used[e.d] > 1:
				g.fail("la même clé ou la même chaîne sert aussi à un autre certificat")
			case rewriter.MatchString(e.d.file.notes):
				g.fail("%s semble écrit par un autre outil (Ansible, Plesk…), qui annulerait le changement : faites-le dans cet outil", e.d.file.real)
			}
		}
	}
	return out
}

func (g *group) fail(format string, a ...any) {
	if g.problem == nil {
		g.problem = fmt.Errorf(format, a...)
	}
}

// change remplace les chemins dans les fichiers concernés, sans toucher au reste.
func change(edits []setting, paths map[string]string) (files []*confFile, after map[*confFile][]byte) {
	after = map[*confFile][]byte{}
	byReal := map[string]*confFile{} // un même fichier peut être inclus plusieurs fois
	type cut struct {
		arg
		to string
	}
	cuts := map[*confFile][]cut{}
	for _, e := range edits {
		f := byReal[e.d.file.real]
		if f == nil {
			f = e.d.file
			byReal[f.real] = f
			files = append(files, f)
		}
		c := cut{e.d.args[0], paths[e.path]}
		if !slices.Contains(cuts[f], c) {
			cuts[f] = append(cuts[f], c)
		}
	}
	for f, list := range cuts {
		slices.SortFunc(list, func(a, b cut) int { return a.start - b.start })
		var out []byte
		at := 0
		for _, c := range list {
			out = append(append(out, f.data[at:c.start]...), c.to...)
			at = c.end
		}
		after[f] = append(out, f.data[at:]...)
	}
	return files, after
}
