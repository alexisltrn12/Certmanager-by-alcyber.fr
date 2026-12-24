package proto

import "time"

// certserver et certupdater échangent deux petits fichiers dans le dossier de données. certserver y dépose une demande ;
// certupdater, qui a les droits sur la machine, décide seul s'il la suit et raconte où il en est.
const (
	UpdateRequestFile = "update-request.json"
	UpdaterStatusFile = "updater.json"

	// UpdaterAlive : passé ce délai sans nouvelles, le programme de mise à jour est considéré comme arrêté.
	UpdaterAlive = 3 * time.Minute
)

// ServerUpdate est la demande. Elle ne contient ni adresse, ni commande, ni chemin.
type ServerUpdate struct {
	ID      string    `json:"id"`
	Version string    `json:"version"`
	At      time.Time `json:"at"`
}

type UpdaterStatus struct {
	Seen time.Time `json:"seen"` // dernier signe de vie

	// Dernière demande traitée, ou en cours si Done est faux.
	ID      string `json:"id"`
	Version string `json:"version"`
	Step    string `json:"step"` // download | backup | start | rollback
	Done    bool   `json:"done"`
	Failed  bool   `json:"failed"`
	Message string `json:"message"`
}
