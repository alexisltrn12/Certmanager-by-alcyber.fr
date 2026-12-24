package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"certmanager/internal/proto"
)

func TestServerUpdate(t *testing.T) {
	s, c := newTest(t)
	s.cfg.CheckUpdates = true
	s.update.version, s.update.published, s.update.okAt = "99.0.0", time.Now(), time.Now()
	status := func(st proto.UpdaterStatus) {
		st.Seen = time.Now()
		b, _ := json.Marshal(st)
		os.WriteFile(filepath.Join(s.cfg.DataDir, proto.UpdaterStatusFile), b, 0o600)
	}
	ask := func(v string) int {
		code, _ := c.call("POST", "/api/server-update", map[string]any{"version": v})
		return code
	}
	view := func() map[string]any {
		_, m := c.call("GET", "/api/state", nil)
		return m["serverUpdate"].(map[string]any)
	}
	last := func() string { ev := s.store.View().Events; return ev[len(ev)-1].Message }

	if view()["ready"] != false || ask("99.0.0") != 400 {
		t.Error("demande acceptée sans certupdater")
	}
	status(proto.UpdaterStatus{})
	if ask("98.0.0") != 400 || ask("") != 400 {
		t.Error("version choisie par le navigateur")
	}
	if view()["ready"] != true || ask("99.0.0") != 200 {
		t.Fatal("demande refusée")
	}
	if ask("99.0.0") != 400 {
		t.Error("deux demandes à la fois")
	}
	req, _ := s.updateFiles()
	if req == nil || req.Version != "99.0.0" || view()["running"] != true {
		t.Fatal(req)
	}
	s.checkUpdateResult(time.Now())
	status(proto.UpdaterStatus{ID: req.ID, Version: "99.0.0", Step: "download"})
	s.checkUpdateResult(time.Now())
	if v := view(); v["running"] != true || v["step"] != "download" {
		t.Error(v)
	}

	status(proto.UpdaterStatus{ID: req.ID, Version: "99.0.0", Done: true, Failed: true, Message: "panne"})
	s.checkUpdateResult(time.Now())
	if v := view(); v["running"] != false || v["error"] != "panne" || !strings.HasPrefix(last(), "Échec de la mise à jour de Certmanager") {
		t.Error(v, last())
	}

	// Réussie : notée une seule fois.
	ask("99.0.0")
	req, _ = s.updateFiles()
	status(proto.UpdaterStatus{ID: req.ID, Version: "99.0.0", Done: true})
	s.checkUpdateResult(time.Now())
	n := len(s.store.View().Events)
	s.checkUpdateResult(time.Now())
	if last() != "Mise à jour de Certmanager en version 99.0.0 réussie" || len(s.store.View().Events) != n {
		t.Error(last())
	}

	// certupdater arrêté juste après la demande : elle n'attend pas pour toujours.
	ask("99.0.0")
	s.checkUpdateResult(time.Now().Add(updaterSlow + time.Second))
	if view()["running"] != false || !strings.Contains(last(), "ne répond pas") {
		t.Error(last())
	}
}
