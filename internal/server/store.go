package server

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"certmanager/internal/proto"
)

type Version struct {
	ID          string    `json:"id"`
	CreatedAt   time.Time `json:"createdAt"`
	LeafPEM     string    `json:"leafPem"`
	ChainPEM    string    `json:"chainPem"`
	KeyEnc      string    `json:"keyEnc"`
	Fingerprint string    `json:"fingerprint"`
	Thumbprint  string    `json:"thumbprint"`
	NotBefore   time.Time `json:"notBefore"`
	NotAfter    time.Time `json:"notAfter"`
	IssuerCN    string    `json:"issuerCn"`
	SANs        []string  `json:"sans"`
	RevokedAt   time.Time `json:"revokedAt,omitzero"`
}

type Certificate struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Source      string    `json:"source"` // import | issuer | csr
	Issuer      string    `json:"issuer"`
	Domains     []string  `json:"domains"`
	KeyType     string    `json:"keyType"`
	Org         string    `json:"org"`
	Country     string    `json:"country"`
	AutoRenew   bool      `json:"autoRenew"`
	Replace     bool      `json:"replace,omitempty"` // révoqué, son remplaçant est attendu même sans renouvellement automatique
	RenewDays   int       `json:"renewDays"`         // 0 : un tiers de la durée de vie
	Versions    []Version `json:"versions"`
	PendingKey  string    `json:"pendingKey"`
	PendingCSR  string    `json:"pendingCsr"`
	LastError   string    `json:"lastError"`
	Failures    int       `json:"failures"`
	NextTry     time.Time `json:"nextTry"`
	AlertedDays int       `json:"alertedDays"` // dernier seuil signalé, 0 si aucun
	CreatedAt   time.Time `json:"createdAt"`
}

func (c *Certificate) Current() *Version {
	if len(c.Versions) == 0 {
		return nil
	}
	return &c.Versions[len(c.Versions)-1]
}

// automatic dit si le serveur redemande lui-même ce certificat, à la date prévue ou après un échec.
func (c *Certificate) automatic() bool {
	v := c.Current()
	return c.Source == "issuer" && (c.AutoRenew || v == nil || c.Replace && v.revoked())
}

// renewEvery est l'écart minimal entre deux renouvellements (repris dans app.js) : Let's Encrypt refuse
// plus de cinq certificats identiques par semaine, soit un toutes les 34 heures.
const renewEvery = 36 * time.Hour

// RenewAt est la date à partir de laquelle le certificat doit être renouvelé.
func (c *Certificate) RenewAt() time.Time {
	v := c.Current()
	if v == nil {
		return time.Time{}
	}
	life := v.NotAfter.Sub(v.NotBefore)
	margin := life / 3
	// Le délai choisi est respecté tel quel, sauf s'il ferait renouveler en boucle.
	if chosen := time.Duration(c.RenewDays) * 24 * time.Hour; chosen > 0 && life-chosen >= renewEvery {
		margin = chosen
	}
	return v.NotAfter.Add(-margin)
}

type Agent struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	OS           string    `json:"os"`
	Arch         string    `json:"arch"`
	Version      string    `json:"version"`
	SecretHash   string    `json:"secretHash"`
	RelinkHash   string    `json:"relinkHash,omitempty"` // accès précédent, jusqu'au premier passage avec le nouveau
	Suspended    bool      `json:"suspended,omitempty"`  // autorité volée : à relier à nouveau
	CAs          []string  `json:"cas,omitempty"`        // empreintes des autorités que l'agent reconnaît
	Hooks        []string  `json:"hooks"`
	LastSeen     time.Time `json:"lastSeen"`
	CreatedAt    time.Time `json:"createdAt"`
	OfflineAlert bool      `json:"offlineAlert"`
	Outside      bool      `json:"outside,omitempty"` // dernier passage par le port des machines extérieures

	Addresses []AgentAddress `json:"addresses,omitempty"` // la dernière utilisée à la fin

	Machine *Machine `json:"machine,omitempty"` // seule machine admise avec cet accès ; nil avant l'agent 1.21
	Clones  []Clone  `json:"clones,omitempty"`  // autres machines qui s'en servent

	Update *AgentUpdate  `json:"update,omitempty"`
	Target *proto.Target `json:"target,omitempty"` // annoncé par l'agent à chaque passage
}

// AgentUpdate est une mise à jour demandée depuis l'interface, effacée une fois réussie.
type AgentUpdate struct {
	ID      string    `json:"id"`
	Version string    `json:"version"`
	At      time.Time `json:"at"`
	Failed  bool      `json:"failed"`
	Message string    `json:"message"`
}

type Token struct {
	Hash      string    `json:"hash"`
	ExpiresAt time.Time `json:"expiresAt"`
}

type Deployment struct {
	ID         string            `json:"id"`
	CertID     string            `json:"certId"`
	AgentID    string            `json:"agentId"`
	Kind       string            `json:"kind"`
	Params     map[string]string `json:"params"`
	Generation int               `json:"generation"`
	Status     string            `json:"status"` // pending | ok | failed
	Message    string            `json:"message"`
	AppliedID  string            `json:"appliedId"`
	UpdatedAt  time.Time         `json:"updatedAt"`
	OldGone    bool              `json:"oldGone,omitempty"` // l'ancien certificat du site n'est plus sur la machine
}

type Event struct {
	Seq     int64     `json:"seq,omitempty"` // numéro de ligne dans la base
	At      time.Time `json:"at"`
	Level   string    `json:"level"` // info | warn | error
	Message string    `json:"message"`
}

type DB struct {
	AdminHash    string                  `json:"adminHash"`
	MustChange   bool                    `json:"mustChange,omitempty"` // le mot de passe de départ est encore en place
	Certificates map[string]*Certificate `json:"certificates"`
	Trash        map[string]*Trashed     `json:"trash,omitempty"`
	Agents       map[string]*Agent       `json:"agents"`
	Deployments  map[string]*Deployment  `json:"deployments"`
	Tokens       []Token                 `json:"tokens"`
	Events       []Event                 `json:"events"`
	ACMEKeys     map[string]string       `json:"acmeKeys"`
	Issuers      []ManagedIssuer         `json:"issuers"`
	Authorities  []LocalAuthority        `json:"authorities,omitempty"`
	Mail         *MailSettings           `json:"mail,omitempty"`
	MailTexts    *MailTexts              `json:"mailTexts,omitempty"`
	Notify       *NotifySettings         `json:"notify,omitempty"`
	LDAP         *LDAPSettings           `json:"ldap,omitempty"`
	TOTP         *TOTPSettings           `json:"totp,omitempty"`
	Accounts     map[string]*Account     `json:"accounts,omitempty"` // comptes de l'annuaire, par identifiant stable
	APIKeys      []APIKey                `json:"apiKeys,omitempty"`
	SIEM         *SIEMSettings           `json:"siem,omitempty"`
	SIEMPos      int64                   `json:"siemPos,omitempty"` // octets d'audit.log déjà envoyés
	Backup       *BackupSettings         `json:"backup,omitempty"`
	BackupState  *BackupState            `json:"backupState,omitempty"`
	BackupSSHEnc string                  `json:"backupSshEnc,omitempty"` // clé SSH du serveur, pour déposer les sauvegardes
	BackupQuiet  bool                    `json:"backupQuiet,omitempty"`  // rappel masqué : sauvegarde faite autrement
	Web          *WebSettings            `json:"web,omitempty"`
	Outside      *OutsideSettings        `json:"outside,omitempty"`
	Idle         *int                    `json:"idle,omitempty"` // minutes sans activité avant la déconnexion, 0 pour jamais
	ServerCA     *ServerCAState          `json:"serverCa,omitempty"`
	PFXPassEnc   string                  `json:"pfxPassEnc,omitempty"` // mot de passe PFX par défaut
}

// Store garde l'état dans une base SQLite, avec une copie en mémoire pour la lecture.
// Chaque modification part d'une copie : en cas d'erreur, rien ne change.
type Store struct {
	mu   sync.RWMutex
	path string
	conn *sql.DB
	raw  []byte
	rows rowSet
	db   *DB
	aead cipher.AEAD
}

var errNotFound = errors.New("élément introuvable")

func decodeDB(raw []byte) (*DB, error) {
	db := &DB{}
	if err := json.Unmarshal(raw, db); err != nil {
		return nil, err
	}
	if db.Certificates == nil {
		db.Certificates = map[string]*Certificate{}
	}
	if db.Trash == nil {
		db.Trash = map[string]*Trashed{}
	}
	if db.Agents == nil {
		db.Agents = map[string]*Agent{}
	}
	if db.Deployments == nil {
		db.Deployments = map[string]*Deployment{}
	}
	if db.Accounts == nil {
		db.Accounts = map[string]*Account{}
	}
	if db.ACMEKeys == nil {
		db.ACMEKeys = map[string]string{}
	}
	return db, nil
}

func OpenStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{path: filepath.Join(dir, dbFile)}
	var err error
	if s.conn, err = openDatabase(s.path); err != nil {
		return nil, err
	}
	if err := s.load(dir); err != nil {
		s.conn.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) load(dir string) error {
	if err := s.prepare(dir); err != nil {
		return err
	}
	err := inTx(s.conn, func(tx *sql.Tx) (err error) {
		s.rows, err = loadRows(tx, storeTables...)
		return err
	})
	if err == nil {
		s.raw, err = s.rows.raw()
	}
	if err == nil {
		s.db, err = decodeDB(s.raw)
	}
	if err != nil {
		return fmt.Errorf("base %s illisible : %w", s.path, err)
	}
	return nil
}

func (s *Store) Close() error { return s.conn.Close() }

func (s *Store) loadKey(dir string, fresh bool) error {
	key, err := masterKey(dir, fresh)
	if err != nil {
		return err
	}
	return s.setKey(key)
}

func (s *Store) setKey(key []byte) error {
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	s.aead, err = cipher.NewGCM(block)
	return err
}

func masterKey(dir string, fresh bool) ([]byte, error) {
	enc := os.Getenv("CERTMANAGER_MASTER_KEY")
	path := filepath.Join(dir, "master.key")
	if enc == "" {
		b, err := os.ReadFile(path)
		switch {
		case err == nil:
			enc = string(b)
		case errors.Is(err, os.ErrNotExist) && fresh:
			enc = base64.StdEncoding.EncodeToString(randBytes(32))
			if err := WriteFileAtomic(path, []byte(enc+"\n"), 0o600); err != nil {
				return nil, err
			}
		case errors.Is(err, os.ErrNotExist):
			return nil, fmt.Errorf("clé maîtresse absente (%s) : restaurez-la, sinon les clés privées ne sont pas lisibles", path)
		default:
			return nil, err
		}
	}
	return parseMasterKey(enc)
}

func parseMasterKey(enc string) ([]byte, error) {
	k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(enc))
	if err != nil || len(k) != 32 {
		return nil, errors.New("clé maîtresse invalide : il faut 32 octets encodés en base64")
	}
	return k, nil
}

// View renvoie un instantané à ne jamais modifier.
func (s *Store) View() *DB {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.db
}

func (s *Store) Update(fn func(*DB) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next, err := decodeDB(s.raw)
	if err != nil {
		return err
	}
	if err := fn(next); err != nil {
		return err
	}
	numberEvents(next)
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	rows, err := next.rows()
	if err != nil {
		return err
	}
	if err := inTx(s.conn, func(tx *sql.Tx) error { return saveRows(tx, s.rows, rows) }); err != nil {
		return fmt.Errorf("enregistrement impossible dans la base : %w", err)
	}
	// On relit pour que l'instantané ne partage rien avec ce que fn a gardé.
	if next, err = decodeDB(raw); err != nil {
		return err
	}
	s.raw, s.rows, s.db = raw, rows, next
	return nil
}

func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(mode); err == nil || os.PathSeparator == '\\' {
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

// Seal chiffre un secret ; label le lie à son usage pour empêcher les échanges.
func (s *Store) Seal(plain, label string) string {
	nonce := randBytes(s.aead.NonceSize())
	return base64.StdEncoding.EncodeToString(s.aead.Seal(nonce, nonce, []byte(plain), []byte(label)))
}

func (s *Store) Unseal(enc, label string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(enc)
	n := s.aead.NonceSize()
	if err != nil || len(b) < n {
		return "", errors.New("secret chiffré illisible")
	}
	p, err := s.aead.Open(nil, b[:n], b[n:], []byte(label))
	if err != nil {
		return "", errors.New("déchiffrement impossible : la clé maîtresse ne correspond pas")
	}
	return string(p), nil
}

func randBytes(n int) []byte { b := make([]byte, n); rand.Read(b); return b }
func newID() string          { return hex.EncodeToString(randBytes(8)) }
func newSecret() string      { return base64.RawURLEncoding.EncodeToString(randBytes(32)) }
func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

const pbkdfIter = 600_000

func hashPassword(p string) string {
	salt := randBytes(16)
	k, _ := pbkdf2.Key(sha256.New, p, salt, pbkdfIter, 32)
	return hex.EncodeToString(salt) + ":" + hex.EncodeToString(k)
}

func checkPassword(hash, p string) bool {
	a, b, _ := strings.Cut(hash, ":")
	salt, _ := hex.DecodeString(a)
	want, _ := hex.DecodeString(b)
	k, err := pbkdf2.Key(sha256.New, p, salt, pbkdfIter, 32)
	return err == nil && len(want) == 32 && subtle.ConstantTimeCompare(k, want) == 1
}
