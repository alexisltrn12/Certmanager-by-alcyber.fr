// Package proto décrit les messages échangés entre l'agent et le serveur.
package proto

const AgentVersion = "1.0.0"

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
}

type SyncResponse struct {
	Deployments []Deployment `json:"deployments"`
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
