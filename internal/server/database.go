package server

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	_ "modernc.org/sqlite"
)

const (
	dbFile        = "certmanager.db"
	dbVersion     = 1
	legacyFile    = "certmanager.json" // jusqu'à la 1.7
	legacyDisco   = "discovery.json"
	importedExt   = ".importe"
	keyCheckLabel = "key-check"
)

// Une ligne par élément : seul ce qui change est écrit.
const dbSchema = `
CREATE TABLE meta         (id TEXT PRIMARY KEY NOT NULL, data TEXT NOT NULL);
CREATE TABLE settings     (id TEXT PRIMARY KEY NOT NULL, data TEXT NOT NULL);
CREATE TABLE certificates (id TEXT PRIMARY KEY NOT NULL, data TEXT NOT NULL);
CREATE TABLE agents       (id TEXT PRIMARY KEY NOT NULL, data TEXT NOT NULL);
CREATE TABLE deployments  (id TEXT PRIMARY KEY NOT NULL, data TEXT NOT NULL);
CREATE TABLE tokens       (id TEXT PRIMARY KEY NOT NULL, data TEXT NOT NULL);
CREATE TABLE events       (id INTEGER PRIMARY KEY NOT NULL, data TEXT NOT NULL);
CREATE TABLE discovery    (id TEXT PRIMARY KEY NOT NULL, data TEXT NOT NULL);
`

var storeTables = []string{"settings", "certificates", "agents", "deployments", "tokens", "events"}

type rowKey struct{ table, id string }
type rowSet map[rowKey]string // contenu en JSON

func (r rowSet) put(table, id string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	r[rowKey{table, id}] = string(b)
	return nil
}

// openDatabase ouvre la base et la garde verrouillée : le serveur en a une copie en mémoire,
// un second programme ne doit donc pas pouvoir la modifier.
func openDatabase(path string) (*sql.DB, error) {
	// Le fichier est créé ici pour n'être lisible que par son propriétaire. S'il existe, on n'y
	// touche pas : le refermer ferait perdre les verrous déjà pris par ce programme.
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
		if err != nil {
			return nil, err
		}
		f.Close()
	}
	p := filepath.ToSlash(path)
	if !strings.HasPrefix(p, "/") { // C:/…
		p = "/" + p
	}
	q := url.Values{"_pragma": {"busy_timeout(5000)", "locking_mode(EXCLUSIVE)", "synchronous(FULL)"}, "_txlock": {"exclusive"}}
	u := url.URL{Scheme: "file", Path: p, RawQuery: q.Encode()}
	conn, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	conn.SetMaxOpenConns(1)
	tx, err := conn.Begin() // prend le verrou
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		conn.Close()
		if strings.Contains(err.Error(), "SQLITE_BUSY") {
			return nil, fmt.Errorf("la base %s est déjà utilisée : arrêtez d'abord le serveur", path)
		}
		return nil, fmt.Errorf("base %s illisible : %w", path, err)
	}
	return conn, nil
}

func loadRows(tx *sql.Tx, tables ...string) (rowSet, error) {
	out := rowSet{}
	for _, t := range tables {
		rows, err := tx.Query("SELECT id, data FROM " + t)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id, data string
			if err := rows.Scan(&id, &data); err != nil {
				rows.Close()
				return nil, err
			}
			out[rowKey{t, id}] = data
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// saveRows n'écrit que les différences entre deux états.
func saveRows(tx *sql.Tx, old, next rowSet) error {
	for k := range old {
		if _, ok := next[k]; !ok {
			if _, err := tx.Exec("DELETE FROM "+k.table+" WHERE id = ?", k.id); err != nil {
				return err
			}
		}
	}
	for k, v := range next {
		if o, ok := old[k]; ok && o == v {
			continue
		}
		if _, err := tx.Exec("INSERT INTO "+k.table+" (id, data) VALUES (?, ?) ON CONFLICT (id) DO UPDATE SET data = excluded.data", k.id, v); err != nil {
			return err
		}
	}
	return nil
}

func inTx(conn *sql.DB, fn func(*sql.Tx) error) error {
	tx, err := conn.Begin()
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// numberEvents donne aux nouveaux événements le numéro de leur ligne.
func numberEvents(db *DB) {
	var last int64
	for i := range db.Events {
		if db.Events[i].Seq == 0 {
			db.Events[i].Seq = last + 1
		}
		last = db.Events[i].Seq
	}
}

func (db *DB) rows() (rowSet, error) {
	out := rowSet{}
	var errs []error
	put := func(table, id string, v any) { errs = append(errs, out.put(table, id, v)) }
	for id, v := range db.Certificates {
		put("certificates", id, v)
	}
	for id, v := range db.Agents {
		put("agents", id, v)
	}
	for id, v := range db.Deployments {
		put("deployments", id, v)
	}
	for _, v := range db.Tokens {
		put("tokens", v.Hash, v)
	}
	for _, v := range db.Events {
		put("events", strconv.FormatInt(v.Seq, 10), v)
	}
	// Tout le reste, champs futurs compris, est un réglage.
	b, err := json.Marshal(db)
	if err != nil {
		return nil, err
	}
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(b, &fields); err != nil {
		return nil, err
	}
	for name, v := range fields {
		if !slices.Contains(storeTables, name) && string(v) != "null" {
			put("settings", name, v)
		}
	}
	return out, errors.Join(errs...)
}

// raw rassemble les lignes dans le format JSON de DB.
func (r rowSet) raw() ([]byte, error) {
	out := map[string]any{}
	sets := map[string]map[string]json.RawMessage{"certificates": {}, "agents": {}, "deployments": {}}
	tokens := []json.RawMessage{}
	events := map[int64]json.RawMessage{}
	for k, v := range r {
		switch k.table {
		case "settings":
			out[k.id] = json.RawMessage(v)
		case "tokens":
			tokens = append(tokens, json.RawMessage(v))
		case "events":
			n, err := strconv.ParseInt(k.id, 10, 64)
			if err != nil {
				return nil, err
			}
			events[n] = json.RawMessage(v)
		default:
			sets[k.table][k.id] = json.RawMessage(v)
		}
	}
	for name, v := range sets {
		out[name] = v
	}
	list := []json.RawMessage{}
	for _, n := range slices.Sorted(maps.Keys(events)) {
		list = append(list, events[n])
	}
	out["tokens"], out["events"] = tokens, list
	return json.Marshal(out)
}

// prepare crée les tables au premier démarrage, en y reprenant les fichiers JSON d'une version
// précédente. Tout se fait en une transaction : en cas d'erreur, rien n'a changé.
func (s *Store) prepare(dir string) error {
	var version int
	if err := s.conn.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("base %s illisible : %w", s.path, err)
	}
	if version > dbVersion {
		return fmt.Errorf("la base %s vient d'une version plus récente de Certmanager : mettez ce programme à jour", s.path)
	}
	legacy := filepath.Join(dir, legacyFile)
	old, err := os.ReadFile(legacy)
	hasOld := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	sum := sha256.Sum256(old)
	digest := hex.EncodeToString(sum[:])

	if err := s.loadKey(dir, version == 0 && !hasOld); err != nil {
		return err
	}
	if version == 0 {
		if err := inTx(s.conn, func(tx *sql.Tx) error {
			if _, err := tx.Exec(dbSchema + fmt.Sprintf("PRAGMA user_version = %d;", dbVersion)); err != nil {
				return err
			}
			meta := rowSet{{"meta", keyCheckLabel}: s.Seal("ok", keyCheckLabel)}
			if hasOld {
				if err := s.importJSON(tx, legacy, old); err != nil {
					return err
				}
				importDiscovery(tx, filepath.Join(dir, legacyDisco))
				meta[rowKey{"meta", "imported"}] = digest
			}
			return saveRows(tx, nil, meta)
		}); err != nil {
			return err
		}
	}

	var check, imported string
	if err := inTx(s.conn, func(tx *sql.Tx) error {
		meta, err := loadRows(tx, "meta")
		check, imported = meta[rowKey{"meta", keyCheckLabel}], meta[rowKey{"meta", "imported"}]
		return err
	}); err != nil {
		return fmt.Errorf("base %s illisible : %w", s.path, err)
	}
	if _, err := s.Unseal(check, keyCheckLabel); err != nil {
		return errors.New("la clé maîtresse n'est pas celle de cette base : remettez la bonne (fichier master.key ou variable CERTMANAGER_MASTER_KEY)")
	}
	if !hasOld {
		return nil
	}
	if imported != digest {
		return fmt.Errorf("%s et %s contiennent des données différentes : gardez celui qui est à jour et déplacez l'autre hors du dossier", legacy, s.path)
	}
	// L'ancien fichier reste disponible pour un retour en arrière, sous un autre nom.
	for _, p := range []string{legacy, filepath.Join(dir, legacyDisco)} {
		if err := os.Rename(p, p+importedExt); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	log.Printf("Données reprises dans %s. L'ancien fichier est conservé : %s", s.path, legacy+importedExt)
	return nil
}

func (s *Store) importJSON(tx *sql.Tx, path string, raw []byte) error {
	db, err := decodeDB(raw)
	if err != nil {
		return fmt.Errorf("%s illisible : %w", path, err)
	}
	for _, c := range db.Certificates {
		for _, v := range c.Versions {
			if v.KeyEnc == "" {
				continue
			}
			if _, err := s.Unseal(v.KeyEnc, "key:"+v.ID); err != nil {
				return fmt.Errorf("reprise de %s annulée, clé privée de %s : %w", path, c.Name, err)
			}
		}
	}
	numberEvents(db)
	want, err := db.rows()
	if err != nil {
		return err
	}
	if err := saveRows(tx, nil, want); err != nil {
		return err
	}
	// Relecture complète avant de valider : la base doit redonner exactement les mêmes données.
	got, err := loadRows(tx, storeTables...)
	if err != nil {
		return err
	}
	back, err := got.raw()
	if err != nil {
		return err
	}
	again, err := decodeDB(back)
	if err != nil {
		return err
	}
	if got, err = again.rows(); err != nil {
		return err
	}
	if !maps.Equal(want, got) {
		return fmt.Errorf("reprise de %s annulée : la base ne contient pas les mêmes données", path)
	}
	return nil
}

// importDiscovery n'empêche jamais le démarrage : l'inventaire se retrouve en relançant l'analyse.
func importDiscovery(tx *sql.Tx, path string) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	var d discoveryData
	var rows rowSet
	if err == nil {
		err = json.NewDecoder(bytes.NewReader(b)).Decode(&d)
	}
	if err == nil {
		rows, err = d.rows()
	}
	if err == nil {
		err = saveRows(tx, nil, rows)
	}
	if err != nil {
		log.Printf("%s illisible, l'inventaire repart de zéro : %v", path, err)
	}
}
