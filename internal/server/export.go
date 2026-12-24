package server

import (
	"archive/zip"
	"bytes"
	"net/http"
	"time"

	"certmanager/internal/pki"
)

// certExport remet le certificat en service avec sa clé privée.
// Le mot de passe du compte est redemandé : une session laissée ouverte ne suffit pas.
func (s *Server) certExport(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Format, Password, Confirm string
		UseDefault, SaveDefault   bool // mot de passe PFX par défaut : l'utiliser, ou garder celui-ci
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	c := s.store.View().Certificates[r.PathValue("id")]
	if c == nil {
		return nil, errNotFound
	}
	v := c.Current()
	if v == nil {
		return nil, bad("ce certificat n'a pas encore été délivré")
	}
	label, ext := "", ""
	switch in.Format {
	case "pfx", "pfx-legacy":
		if in.UseDefault {
			if s.store.View().PFXPassEnc == "" {
				return nil, bad("aucun mot de passe PFX par défaut n'est défini")
			}
		} else if err := checkPFXPassword(in.Password); err != nil {
			return nil, err
		}
		label, ext = "PFX", ".pfx"
	case "pem":
		label, ext = "PEM avec clé", ".pem"
	case "zip":
		label, ext = "ZIP avec clé", ".zip"
	default:
		return nil, bad("format d'export inconnu")
	}
	if err := s.confirm(r, in.Confirm); err != nil {
		return nil, err
	}
	key, err := s.store.Unseal(v.KeyEnc, "key:"+v.ID)
	if err != nil {
		return nil, err
	}
	var out []byte
	switch in.Format {
	case "pem":
		out = []byte(key + v.LeafPEM + v.ChainPEM)
	case "zip":
		out, err = zipFiles([][2]string{{"certificat.crt", v.LeafPEM}, {"chaine.crt", v.ChainPEM},
			{"certificat-et-chaine.crt", v.LeafPEM + v.ChainPEM}, {"cle-privee.key", key}})
	default:
		if in.UseDefault {
			if in.Password, err = s.store.Unseal(s.store.View().PFXPassEnc, pfxLabel); err != nil {
				return nil, err
			}
		}
		out, err = exportPFX(v, key, in.Password, in.Format == "pfx-legacy")
	}
	if err != nil {
		return nil, err
	}
	s.eventBy(r, "warn", "Clé privée de %s exportée (%s) par %s depuis %s", c.Name, label, s.who(r), clientIP(r))
	if label == "PFX" && in.SaveDefault && !in.UseDefault {
		if err := s.setPFXPassword(r, in.Password); err != nil {
			return nil, err
		}
	}
	return map[string]any{"ext": ext, "data": out}, nil // []byte : base64 en JSON
}

const pfxLabel = "pfx-default"

func checkPFXPassword(p string) error {
	if len([]rune(p)) < 8 {
		return bad("le mot de passe du fichier PFX doit compter au moins 8 caractères")
	}
	return nil
}

func (s *Server) setPFXPassword(r *http.Request, p string) error {
	enc := s.store.Seal(p, pfxLabel)
	if err := s.store.Update(func(d *DB) error { d.PFXPassEnc = enc; return nil }); err != nil {
		return err
	}
	s.eventBy(r, "warn", "Mot de passe PFX par défaut défini par %s", s.who(r))
	return nil
}

func (s *Server) pfxPasswordSave(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct{ Password, Confirm string }
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	if err := checkPFXPassword(in.Password); err != nil {
		return nil, err
	}
	// Qui choisit ce mot de passe peut ouvrir les prochains fichiers PFX.
	if err := s.confirm(r, in.Confirm); err != nil {
		return nil, err
	}
	return nil, s.setPFXPassword(r, in.Password)
}

func (s *Server) pfxPasswordDelete(_ http.ResponseWriter, r *http.Request) (any, error) {
	if err := s.store.Update(func(d *DB) error { d.PFXPassEnc = ""; return nil }); err != nil {
		return nil, err
	}
	s.eventBy(r, "warn", "Mot de passe PFX par défaut supprimé par %s", s.who(r))
	return nil, nil
}

func exportPFX(v *Version, key, password string, legacy bool) ([]byte, error) {
	k, err := pki.ParseKey([]byte(key))
	if err != nil {
		return nil, err
	}
	certs, err := pki.ParseCerts([]byte(v.LeafPEM + v.ChainPEM))
	if err != nil {
		return nil, err
	}
	m := &pki.Material{Leaf: certs[0], Chain: certs[1:], Key: k}
	if legacy {
		return pki.EncodePFX(m, password)
	}
	return pki.EncodeModernPFX(m, password)
}

func zipFiles(files [][2]string) ([]byte, error) {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, f := range files {
		if f[1] == "" {
			continue // pas de chaîne
		}
		h := &zip.FileHeader{Name: f[0], Method: zip.Deflate, Modified: time.Now()}
		h.SetMode(0o600)
		w, err := z.CreateHeader(h)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write([]byte(f[1])); err != nil {
			return nil, err
		}
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
