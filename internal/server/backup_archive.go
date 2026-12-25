package server

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"certmanager/internal/pki"
	"certmanager/internal/proto"

	"filippo.io/age"
)

// Une sauvegarde est une archive tar.gz chiffrée au format age pour la clé de restauration, que le serveur ne garde
// pas. Elle commence par un sommaire signé : un fichier fabriqué par quelqu'un d'autre est donc refusé.

const (
	backupFormat   = 2 // 2 : clés des autorités internes chiffrées (1.20)
	backupDB       = "data/" + dbFile
	backupAudit    = "data/audit.log"
	backupMaster   = "data/master.key"
	backupManifest = "manifest.json"
	backupSig      = "manifest.sig"
	backupCompose  = "config/compose/" // compose.yaml et .env, depuis la 1.24
	backupSmall    = 16 << 20          // taille maximale des fichiers gardés en mémoire
)

type backupFile struct {
	Name   string `json:"name"` // data/… va dans le dossier de données, config/… est à remettre en place à la main
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	Origin string `json:"origin,omitempty"` // emplacement d'origine des fichiers de config/
	open   func() (io.ReadCloser, error)
}

type manifest struct {
	Format    int          `json:"format"`
	Version   string       `json:"version"`
	CreatedAt time.Time    `json:"createdAt"`
	Host      string       `json:"host"`
	EnvKey    bool         `json:"envKey"`            // la clé maîtresse venait de CERTMANAGER_MASTER_KEY
	Service   string       `json:"service,omitempty"` // nom de Certmanager dans compose.yaml
	Hooks     [][]string   `json:"hooks,omitempty"`   // commandes externes, dont les scripts ne sont pas sauvegardés
	Files     []backupFile `json:"files"`
}

// signKey tire de la clé de restauration la clé qui signe les sauvegardes. Le serveur garde seulement celle-ci.
func signKey(id *age.X25519Identity) ed25519.PrivateKey {
	seed, err := hkdf.Key(sha256.New, []byte(id.String()), nil, "certmanager: signature des sauvegardes", ed25519.SeedSize)
	if err != nil {
		panic(err)
	}
	return ed25519.NewKeyFromSeed(seed)
}

var recoveryKey = regexp.MustCompile(`AGE-SECRET-KEY-1[0-9A-Z]{58}`)

// parseRecoveryKey accepte la clé seule ou tout le fichier téléchargé, qui contient aussi des explications.
func parseRecoveryKey(s string) (*age.X25519Identity, error) {
	id, err := age.ParseX25519Identity(recoveryKey.FindString(strings.ToUpper(strings.Join(strings.Fields(s), ""))))
	if err != nil {
		return nil, errKeyText
	}
	return id, nil
}

func memFile(name, origin string, b []byte) backupFile {
	return backupFile{Name: name, Origin: origin, Size: int64(len(b)),
		open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil }}
}

// backupFiles rassemble tout ce qu'il faut pour remonter le serveur à l'identique. db est une copie de la base.
func (s *Server) backupFiles(db string) ([]backupFile, *manifest, error) {
	m := &manifest{Format: backupFormat, Version: proto.AgentVersion, CreatedAt: time.Now().UTC(), Host: s.cfg.Hostnames[0],
		EnvKey: os.Getenv("CERTMANAGER_MASTER_KEY") != ""}
	st, err := os.Stat(db)
	if err != nil {
		return nil, nil, err
	}
	audit, err := s.audit.Stat()
	if err != nil {
		return nil, nil, err
	}
	key, err := masterKey(s.cfg.DataDir, false)
	if err != nil {
		return nil, nil, err
	}
	files := []backupFile{
		memFile(backupMaster, "", []byte(base64.StdEncoding.EncodeToString(key)+"\n")),
		{Name: backupDB, Size: st.Size(), open: func() (io.ReadCloser, error) { return os.Open(db) }},
		{Name: backupAudit, Size: audit.Size(), open: func() (io.ReadCloser, error) {
			return io.NopCloser(io.NewSectionReader(s.audit, 0, audit.Size())), nil
		}},
	}
	seen := map[string]bool{}
	add := func(p string) error {
		if p == "" || seen[p] {
			return nil
		}
		seen[p] = true
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if rel, err := filepath.Rel(s.cfg.DataDir, p); err == nil && filepath.IsLocal(rel) {
			files = append(files, memFile("data/"+filepath.ToSlash(rel), "", b))
		} else if p == s.cfg.path {
			files = append(files, memFile("config/server.json", p, b))
		} else {
			files = append(files, memFile(fmt.Sprintf("config/%d-%s", len(files), filepath.Base(p)), p, b))
		}
		return nil
	}
	list := []string{s.cfg.path, s.cfg.TLSCert, s.cfg.TLSKey}
	if s.cfg.TLSCert == "" { // les agents ne reconnaissent que cette autorité
		s.caFiles.Lock()
		defer s.caFiles.Unlock()
		crt, key := s.cfg.serverCAFiles()
		list = append(list, crt, key)
	}
	for _, c := range s.cfg.Issuers {
		list = append(list, c.CACert, c.CAKey, c.CAFile)
		for _, h := range [][]string{c.DNSHook, c.Command} {
			if len(h) > 0 {
				m.Hooks = append(m.Hooks, h)
			}
		}
	}
	for _, p := range list {
		if err := add(p); err != nil {
			return nil, nil, err
		}
	}
	var env strings.Builder
	for _, k := range []string{"CERTMANAGER_HOSTNAMES", "CERTMANAGER_PUBLIC_URL", "CERTMANAGER_TRUSTED_PROXIES",
		"CERTMANAGER_CHECK_UPDATES", "CERTMANAGER_SMTP_PASSWORD", "TZ"} {
		if v := os.Getenv(k); v != "" {
			fmt.Fprintf(&env, "%s=%s\n", k, v)
		}
	}
	if env.Len() > 0 {
		files = append(files, memFile("config/variables.env", "", []byte(env.String())))
	}
	if x := s.composeCopy(); x != nil && !x.Shared {
		m.Service = x.Service
		for _, f := range x.Files {
			files = append(files, memFile(backupCompose+path.Base(f.Path), f.Path, f.Content))
		}
	}
	return files, m, nil
}

// composeCopy lit la copie déposée par certupdater ; nil si elle n'existe pas ou n'est pas utilisable.
func (s *Server) composeCopy() *proto.ComposeCopy {
	var x proto.ComposeCopy
	if !readSmall(filepath.Join(s.cfg.DataDir, proto.ComposeFile), &x) || !x.Shared && (x.Service == "" || len(x.Files) == 0) {
		return nil
	}
	seen := map[string]bool{"": true, ".": true, "..": true, "/": true}
	for _, f := range x.Files {
		n := path.Base(f.Path)
		if seen[n] || f.Env != (n == ".env") { // cas rares : deux dossiers, ou un autre nom que .env
			return nil
		}
		seen[n] = true
	}
	return &x
}

// writeBackup écrit une sauvegarde chiffrée dans w, en se servant du dossier tmp pour la copie de la base.
func (s *Server) writeBackup(ctx context.Context, w io.Writer, tmp string, sign ed25519.PrivateKey, to ...age.Recipient) error {
	db := filepath.Join(tmp, "copie.db")
	// Copie cohérente, même si le serveur travaille pendant ce temps.
	if _, err := s.store.conn.ExecContext(ctx, "VACUUM INTO ?", db); err != nil {
		return fmt.Errorf("copie de la base impossible : %w", err)
	}
	defer os.Remove(db)
	files, m, err := s.backupFiles(db)
	if err != nil {
		return err
	}
	for i, f := range files {
		r, err := f.open()
		if err != nil {
			return err
		}
		h := sha256.New()
		_, err = io.Copy(h, r)
		r.Close()
		if err != nil {
			return err
		}
		files[i].SHA256 = hex.EncodeToString(h.Sum(nil))
	}
	m.Files = files
	head, err := json.Marshal(m)
	if err != nil {
		return err
	}
	enc, err := age.Encrypt(w, to...)
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(enc)
	tw := tar.NewWriter(gz)
	all := append([]backupFile{memFile(backupManifest, "", head), memFile(backupSig, "", ed25519.Sign(sign, head))}, files...)
	for _, f := range all {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{Name: f.Name, Mode: 0o600, Size: f.Size, ModTime: m.CreatedAt}); err != nil {
			return err
		}
		r, err := f.open()
		if err != nil {
			return err
		}
		_, err = io.Copy(tw, r)
		r.Close()
		if err != nil {
			return err
		}
	}
	return cmp.Or(tw.Close(), gz.Close(), enc.Close())
}

// backupContent est une sauvegarde ouverte et contrôlée.
type backupContent struct {
	manifest
	small   map[string][]byte // tous les fichiers, sauf la base et audit.log
	Certs   int
	Agents  int
	BadKeys []string // certificats dont une clé privée est illisible
}

var (
	errOtherKey = errors.New("cette clé de restauration n'est pas celle de cette sauvegarde")
	errKeyText  = bad("clé de restauration illisible : copiez-la en entier, de « AGE-SECRET-KEY- » jusqu'à la fin")
)

// WrongKey dit si une nouvelle saisie de la clé peut suffire.
func WrongKey(err error) bool { return errors.Is(err, errOtherKey) || errors.Is(err, errKeyText) }

func errDamaged(err error) error { return fmt.Errorf("sauvegarde incomplète ou abîmée (%w)", err) }

// readBackup déchiffre une sauvegarde, vérifie sa signature et chaque fichier, puis ouvre la base et essaie toutes les
// clés privées. La base est écrite dans dir, et audit.log aussi si audit est vrai. Aucun secret en clair n'est écrit.
func readBackup(r io.Reader, id age.Identity, pub ed25519.PublicKey, dir string, audit bool) (*backupContent, error) {
	plain, err := age.Decrypt(r, id)
	if err != nil {
		var no *age.NoIdentityMatchError
		if errors.As(err, &no) {
			return nil, errOtherKey
		}
		return nil, errDamaged(err)
	}
	damaged := func(err error) (*backupContent, error) { return nil, errDamaged(err) }
	gz, err := gzip.NewReader(plain)
	if err != nil {
		return damaged(err)
	}
	tr := tar.NewReader(gz)
	small := func(name string) ([]byte, error) {
		h, err := tr.Next()
		if err != nil {
			return nil, err
		}
		if h.Name != name || h.Size > backupSmall {
			return nil, fmt.Errorf("%s : fichier inattendu", h.Name)
		}
		return io.ReadAll(tr)
	}
	head, err := small(backupManifest)
	if err != nil {
		return damaged(err)
	}
	sig, err := small(backupSig)
	if err != nil {
		return damaged(err)
	}
	if !ed25519.Verify(pub, head, sig) {
		return nil, errors.New("cette sauvegarde n'a pas été faite par votre serveur : ne l'utilisez pas")
	}
	c := &backupContent{small: map[string][]byte{}}
	if err := json.Unmarshal(head, &c.manifest); err != nil {
		return damaged(err)
	}
	if c.Format < 1 || c.Format > backupFormat {
		return nil, errors.New("cette sauvegarde vient d'une version plus récente de Certmanager")
	}
	for _, f := range c.Files {
		h, err := tr.Next()
		if err != nil {
			return damaged(err)
		}
		if h.Name != f.Name || h.Size != f.Size || h.Typeflag != tar.TypeReg || !filepath.IsLocal(filepath.FromSlash(f.Name)) || path.Clean(f.Name) != f.Name {
			return damaged(fmt.Errorf("%s : fichier inattendu", h.Name))
		}
		sum, buf := sha256.New(), bytes.Buffer{}
		var w io.Writer = &buf
		var out *os.File
		switch {
		case f.Name == backupDB || f.Name == backupAudit && audit:
			if out, err = os.OpenFile(filepath.Join(dir, path.Base(f.Name)), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err != nil {
				return nil, err
			}
			w = out
		case f.Name == backupAudit:
			w = io.Discard
		case f.Size > backupSmall:
			return damaged(fmt.Errorf("%s : fichier inattendu", f.Name))
		}
		_, err = io.Copy(io.MultiWriter(sum, w), tr)
		if out != nil {
			err = cmp.Or(err, out.Sync(), out.Close())
		} else if f.Name != backupAudit {
			c.small[f.Name] = buf.Bytes()
		}
		if err != nil {
			return damaged(err)
		}
		if hex.EncodeToString(sum.Sum(nil)) != f.SHA256 {
			return damaged(fmt.Errorf("%s : contenu modifié", f.Name))
		}
	}
	// Lire jusqu'au bout : c'est ainsi qu'age reconnaît un fichier coupé.
	if _, err := tr.Next(); err != io.EOF {
		return damaged(errors.New("fichier en trop"))
	}
	for _, r := range []io.Reader{gz, plain} {
		if _, err := io.Copy(io.Discard, r); err != nil {
			return damaged(err)
		}
	}
	return c, c.verify(filepath.Join(dir, dbFile))
}

// verify contrôle qu'un serveur redémarrerait avec ces données.
func (c *backupContent) verify(db string) error {
	key, err := parseMasterKey(string(c.small[backupMaster]))
	if err != nil {
		return err
	}
	if _, err := os.Stat(db); err != nil {
		return err
	}
	conn, err := openDatabase(db)
	if err != nil {
		return err
	}
	defer conn.Close()
	s := &Store{path: db, conn: conn}
	if err := s.setKey(key); err != nil {
		return err
	}
	var state string
	var version int
	if err := conn.QueryRow("PRAGMA integrity_check").Scan(&state); err != nil || state != "ok" {
		return errDamaged(fmt.Errorf("integrity_check : %s %v", state, err))
	}
	if err := conn.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version > dbVersion {
		return errors.New("cette sauvegarde vient d'une version plus récente de Certmanager")
	}
	tx, err := conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	meta, err := loadRows(tx, "meta")
	if err != nil {
		return err
	}
	if _, err := s.Unseal(meta[rowKey{"meta", keyCheckLabel}], keyCheckLabel); err != nil {
		return err
	}
	rows, err := loadRows(tx, storeTables...)
	if err != nil {
		return err
	}
	raw, err := rows.raw()
	if err != nil {
		return err
	}
	data, err := decodeDB(raw)
	if err != nil {
		return err
	}
	c.Certs, c.Agents, c.BadKeys = len(data.Certificates), len(data.Agents), data.badKeys(s)

	// Chaque autorité interne doit avoir la bonne clé, sans quoi les agents ne reconnaîtraient plus le serveur.
	for name, b := range c.small {
		k, ok := c.small[strings.TrimSuffix(name, ".crt")+".key"]
		if !ok || !strings.HasSuffix(name, ".crt") {
			continue
		}
		k, _, err := s.openCAKey(k)
		if err == nil {
			err = checkPair(string(b), string(k))
		}
		if err != nil {
			return fmt.Errorf("%s : %w", path.Base(name), err)
		}
	}
	return nil
}

func checkPair(cert, key string) error {
	certs, err := pki.ParseCerts([]byte(cert))
	if err != nil {
		return err
	}
	k, err := pki.ParseKey([]byte(key))
	if err != nil {
		return err
	}
	_, err = pki.Assemble(certs[:1], k)
	return err
}

// badKeys essaie toutes les clés privées, corbeille comprise, et nomme les certificats dont une est illisible.
func (db *DB) badKeys(s *Store) []string {
	var out []string
	check := func(c *Certificate) {
		ok := true
		for _, v := range c.Versions {
			if v.KeyEnc == "" {
				continue
			}
			k, err := s.Unseal(v.KeyEnc, "key:"+v.ID)
			ok = ok && err == nil && checkPair(v.LeafPEM, k) == nil
		}
		if c.PendingKey != "" {
			k, err := s.Unseal(c.PendingKey, "pending")
			if err == nil {
				_, err = pki.ParseKey([]byte(k))
			}
			ok = ok && err == nil
		}
		if !ok {
			out = append(out, c.Name)
		}
	}
	for _, c := range db.Certificates {
		check(c)
	}
	for _, a := range db.Authorities {
		if k, err := s.Unseal(a.KeyEnc, sealCA+a.Name); err != nil || checkPair(a.PEM, k) != nil {
			out = append(out, a.Name)
		}
	}
	for _, t := range db.Trash {
		check(t.Cert)
	}
	slices.Sort(out)
	return out
}
