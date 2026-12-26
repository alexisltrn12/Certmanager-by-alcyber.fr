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
		{64, 0, 43},  // Let's Encrypt à partir de février 2027
		{45, 0, 30},  // puis de février 2028
		{64, 30, 34}, // réglage pensé pour 90 jours, encore possible
		{45, 30, 15}, // le délai choisi est respecté
		{64, 60, 4},
		{90, 88, 2},
		{90, 89, 60}, // trop long : dernier tiers
		{64, 88, 43},
		{6, 30, 4},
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

// Un certificat court, sans renouvellement automatique, ne doit pas alerter pendant les deux tiers de sa vie.
func TestExpiryReminders(t *testing.T) {
	s, _ := newTest(t)
	s.cfg.Alerts.Days = []int{30, 14, 7, 3, 1}
	for _, c := range []struct{ life, left, want int }{
		{90, 31, 0}, {90, 29, 30}, {64, 29, 30}, {45, 29, 0}, {45, 22, 30}, {45, 13, 14}, {45, 6, 7}, {45, -1, -1},
	} {
		now := time.Now()
		x := &Certificate{ID: "c", Name: "c", Source: "import", Versions: []Version{{ID: "v",
			NotBefore: now.AddDate(0, 0, c.left-c.life), NotAfter: now.AddDate(0, 0, c.left)}}}
		s.store.Update(func(d *DB) error { d.Certificates["c"] = x; return nil })
		s.checkExpiry(s.store.View().Certificates["c"], now)
		if got := s.store.View().Certificates["c"].AlertedDays; got != c.want {
			t.Errorf("%+v : rappel %d", c, got)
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
