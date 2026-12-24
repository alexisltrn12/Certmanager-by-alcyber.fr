package server

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"certmanager/internal/proto"
	"certmanager/internal/signing"
)

// certserver ne se met pas à jour lui-même : il dépose une demande, et certupdater, installé à part avec les droits
// nécessaires, télécharge, vérifie et remplace. Voir internal/updater.

// updaterSlow : une demande que certupdater n'a pas prise en compte après ce délai est abandonnée.
const updaterSlow = 2 * time.Minute

type serverUpdateView struct {
	Ready   bool   `json:"ready"` // certupdater est installé et donne signe de vie
	Running bool   `json:"running"`
	Version string `json:"version"`
	Step    string `json:"step"`
	Error   string `json:"error"` // dernier essai en échec
}

func readSmall(path string, v any) bool {
	b, err := os.ReadFile(path)
	return err == nil && json.Unmarshal(b, v) == nil
}

func (s *Server) updateRequestPath() string {
	return filepath.Join(s.cfg.DataDir, proto.UpdateRequestFile)
}

func (s *Server) updateFiles() (req *proto.ServerUpdate, st *proto.UpdaterStatus) {
	var r proto.ServerUpdate
	var u proto.UpdaterStatus
	if readSmall(s.updateRequestPath(), &r) {
		req = &r
	}
	if readSmall(filepath.Join(s.cfg.DataDir, proto.UpdaterStatusFile), &u) {
		st = &u
	}
	return req, st
}

func (s *Server) serverUpdateView(now time.Time) serverUpdateView {
	req, st := s.updateFiles()
	var v serverUpdateView
	if st != nil {
		v.Ready = now.Sub(st.Seen) < proto.UpdaterAlive
		if st.Done && st.Failed && signing.Newer(st.Version, proto.AgentVersion) {
			v.Version, v.Error = st.Version, st.Message
		}
	}
	if req != nil && (st == nil || st.ID != req.ID || !st.Done) {
		v.Running, v.Version, v.Error = true, req.Version, ""
		if st != nil && st.ID == req.ID {
			v.Step = st.Step
		}
	}
	return v
}

// serverUpdate demande l'installation de la dernière version publiée, celle que l'interface affiche.
func (s *Server) serverUpdate(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct{ Version string }
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	now := time.Now()
	s.updateOp.Lock()
	defer s.updateOp.Unlock()
	if v := s.update.view(now); v.Version == "" || v.Version != in.Version {
		return nil, bad("cette version n'est plus la dernière publiée : rechargez la page")
	}
	v := s.serverUpdateView(now)
	if v.Running {
		return nil, bad("une mise à jour est déjà en cours")
	}
	if !v.Ready {
		return nil, bad("le programme de mise à jour ne répond pas : vérifiez le service certupdater sur la machine")
	}
	b, _ := json.Marshal(proto.ServerUpdate{ID: newID(), Version: in.Version, At: now.UTC()})
	// Noté avant : le serveur peut être arrêté dès que la demande est lue.
	s.eventBy(r, "info", "Mise à jour de Certmanager en version %s demandée par %s", in.Version, s.who(r))
	return nil, WriteFileAtomic(s.updateRequestPath(), b, 0o600)
}

// watchUpdate note le résultat d'une demande, le plus souvent au démarrage suivant.
func (s *Server) watchUpdate(ctx context.Context) {
	for {
		s.checkUpdateResult(time.Now())
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}

func (s *Server) checkUpdateResult(now time.Time) {
	s.updateOp.Lock()
	defer s.updateOp.Unlock()
	req, st := s.updateFiles()
	if req == nil {
		return
	}
	mine := st != nil && st.ID == req.ID
	if mine && !st.Done || !mine && now.Sub(req.At) < updaterSlow {
		return
	}
	if err := os.Remove(s.updateRequestPath()); err != nil {
		return // nouvel essai au prochain passage
	}
	switch {
	case !mine:
		s.event("error", "Échec de la mise à jour de Certmanager en version %s : %v", req.Version, "le programme de mise à jour ne répond pas : vérifiez le service certupdater sur la machine")
	case st.Failed:
		s.event("error", "Échec de la mise à jour de Certmanager en version %s : %v", req.Version, clip(st.Message, 4000))
	default:
		s.success(nil, "Mise à jour de Certmanager en version %s réussie", req.Version)
	}
}
