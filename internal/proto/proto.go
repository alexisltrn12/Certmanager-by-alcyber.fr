// Package proto décrit les messages échangés entre l'agent et le serveur.
package proto

const AgentVersion = "1.12.0"

type EnrollRequest struct {
	Token   string `json:"token"`
	Name    string `json:"name"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	Version string `json:"version"`
}

type EnrollResponse struct {
	AgentID string `json:"agentId"`
	Secret  string `json:"secret"`
}

type SyncRequest struct {
	Version string   `json:"version"`
	Hooks   []string `json:"hooks"`

	UpdateFailure *UpdateFailure `json:"updateFailure,omitempty"`
}

type SyncResponse struct {
	Deployments []Deployment `json:"deployments"`
	Discover    int          `json:"discover"` // l'agent relance l'analyse quand ce numéro change
	Update      *Update      `json:"update,omitempty"`
}

// Update propose une nouvelle version de l'agent, à prendre sur /agent/v1/download.
type Update struct {
	ID        string `json:"id"` // change à chaque demande
	Version   string `json:"version"`
	SHA256    string `json:"sha256"`
	Signature string `json:"signature"`
}

type UpdateFailure struct {
	ID      string `json:"id"`
	Message string `json:"message"`
}

const (
	MaxFound  = 500
	MaxPlaces = 30
)

// Discovery liste les certificats présents sur la machine. Aucune clé privée n'est transmise.
type Discovery struct {
	Request int         `json:"request"`
	Certs   []FoundCert `json:"certs"`
	Notes   []string    `json:"notes"`
}

type FoundCert struct {
	DER    []byte  `json:"der"`
	Places []Place `json:"places"`
}

// Place dit où le certificat a été vu.
type Place struct {
	Kind   string `json:"kind"` // file | port | store
	Where  string `json:"where"`
	Detail string `json:"detail,omitempty"` // programme qui écoute sur le port
}

// Deployment est l'état voulu : tel certificat, installé de telle façon.
type Deployment struct {
	ID         string            `json:"id"`
	Kind       string            `json:"kind"`
	Params     map[string]string `json:"params"`
	VersionID  string            `json:"versionId"`
	Generation int               `json:"generation"`
}

type Bundle struct {
	VersionID   string   `json:"versionId"`
	LeafPEM     string   `json:"leafPem"`
	ChainPEM    string   `json:"chainPem"`
	KeyPEM      string   `json:"keyPem"`
	Fingerprint string   `json:"fingerprint"` // SHA-256 du certificat, hexadécimal
	Domains     []string `json:"domains"`
	Name        string   `json:"name"`
}

type Report struct {
	VersionID  string `json:"versionId"`
	Generation int    `json:"generation"`
	OK         bool   `json:"ok"`
	Message    string `json:"message"`
}
