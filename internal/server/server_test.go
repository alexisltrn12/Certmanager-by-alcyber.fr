package server

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func cert(life, renewDays int) *Certificate {
	now := time.Now()
	return &Certificate{RenewDays: renewDays, Versions: []Version{{NotBefore: now, NotAfter: now.AddDate(0, 0, life)}}}
}

func TestRenewAt(t *testing.T) {
	for _, c := range []struct{ life, days, want int }{
		{90, 0, 60},  // dernier tiers
		{47, 10, 37}, // réglage manuel
		{6, 30, 0},   // délai plus long que la validité : jamais immédiatement
	} {
		x := cert(c.life, c.days)
		at := x.RenewAt()
		if got := int(time.Until(at).Hours()/24 + 0.5); c.want > 0 && got != c.want {
			t.Errorf("%+v : renouvellement dans %d jours", c, got)
		}
		if !at.After(time.Now()) {
			t.Errorf("%+v : renouvellement en boucle", c)
		}
	}
}

func TestStore(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	enc := s.Seal("secret", "a")
	if _, err := s.Unseal(enc, "b"); err == nil {
		t.Error("un secret ne doit pas être lisible sous un autre usage")
	}
	s.Update(func(d *DB) error { d.Agents["1"] = &Agent{Name: "ok"}; return nil })
	s.Update(func(d *DB) error { d.Agents["1"].Name = "non"; return errors.New("annulé") })
	if n := s.View().Agents["1"].Name; n != "ok" {
		t.Errorf("modification annulée mais visible : %s", n)
	}
	if _, err := os.Stat(filepath.Join(dir, dbFile)); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s2, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := s2.Unseal(enc, "a"); err != nil || p != "secret" || s2.View().Agents["1"].Name != "ok" {
		t.Error("données perdues à la réouverture")
	}
}

func TestPassword(t *testing.T) {
	h := hashPassword("mot de passe")
	if !checkPassword(h, "mot de passe") || checkPassword(h, "autre") || checkPassword("", "") || strings.Contains(h, "mot") {
		t.Error("contrôle du mot de passe incorrect")
	}
}
