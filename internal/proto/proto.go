// Package proto décrit les messages échangés entre l'agent et le serveur.
package proto

const AgentVersion = "1.28.0"

type EnrollRequest struct {
	Token   string `json:"token"`
	Name    string `json:"name"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	Version string `json:"version"`

	Machine *Identity `json:"machine,omitempty"`
}

type EnrollResponse struct {
	AgentID string `json:"agentId"`
	Secret  string `json:"secret"`
}

// RelinkRequest accompagne l'accès actuel de l'agent ; la réponse, EnrollResponse, en contient un nouveau.
type RelinkRequest struct {
	Token   string `json:"token"`
	Version string `json:"version"`

	Machine *Identity `json:"machine,omitempty"`
}

type SyncRequest struct {
	Version string   `json:"version"`
	Hooks   []string `json:"hooks"`

	UpdateFailure *UpdateFailure `json:"updateFailure,omitempty"`
	Target        *Target        `json:"target,omitempty"`
	CAs           []string       `json:"cas,omitempty"`     // empreintes SHA-256 des autorités reconnues pour joindre le serveur
	OldGone       []string       `json:"oldGone,omitempty"` // sites gérés dont l'ancien certificat n'est plus sur la machine

	Machine *Identity `json:"machine,omitempty"` // absent avant la 1.21
}

// Identity permet au serveur de distinguer une machine de sa copie. Les identifiants matériels sont hachés.
type Identity struct {
	MachineID   string   `json:"machineId"`
	MACs        []string `json:"macs"`
	Host        string   `json:"host"`
	Ticket      string   `json:"ticket"` // accepté au dernier passage
	Next        string   `json:"next"`   // le remplacera si ce passage est accepté
	IntervalSec int      `json:"intervalSec"`
}

const (
	TicketHeader = "X-Certagent-Ticket" // ticket en cours, joint aux autres demandes
	StatusClone  = 409                  // réponse à une copie de la machine
)

// Target dit ce qui est prêt sur la machine pour recevoir un certificat.
type Target struct {
	Services map[string]string `json:"services"` // pourquoi un service ne peut pas être rechargé ; absent s'il est prêt
	Allowed  []string          `json:"allowed"`
	Dirs     []string          `json:"dirs"` // dossiers existants, dans les dossiers autorisés
	More     bool              `json:"more"` // la liste des dossiers est incomplète
	Packages string            `json:"packages,omitempty"`
}

type SyncResponse struct {
	Deployments []Deployment `json:"deployments"`
	Discover    int          `json:"discover"` // l'agent relance l'analyse quand ce numéro change
	Update      *Update      `json:"update,omitempty"`
	Trust       *Trust       `json:"trust,omitempty"`
}

// Trust remplace peu à peu l'autorité du serveur, sur une connexion que l'agent a déjà vérifiée.
type Trust struct {
	Add  string   `json:"add,omitempty"`  // PEM
	Drop []string `json:"drop,omitempty"` // empreintes SHA-256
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
	MaxSites  = 200
	MaxDirs   = 200
)

// Discovery liste les certificats présents sur la machine. Aucune clé privée n'est transmise.
type Discovery struct {
	Request int         `json:"request"`
	Certs   []FoundCert `json:"certs"`
	Notes   []string    `json:"notes"`

	Sites     []Site    `json:"sites,omitempty"`
	SiteNotes []string  `json:"siteNotes,omitempty"` // pourquoi un service web n'a pas pu être lu
	Certbot   []Certbot `json:"certbot,omitempty"`
}

// Site est un certificat servi par Nginx ou Apache, avec le changement exact que l'agent propose.
// Le serveur ne peut que renvoyer cette proposition : l'agent la recalcule et refuse si elle a changé.
type Site struct {
	ID      string `json:"id"` // vide si l'agent ne propose rien ; Problem dit alors pourquoi
	Kind    string `json:"kind"`
	Problem string `json:"problem,omitempty"`

	Container string `json:"container,omitempty"` // conteneur Docker où tourne le service ; les chemins restent ceux de la machine

	Names   []string `json:"names"`           // noms que le nouveau certificat doit couvrir
	Extra   []string `json:"extra,omitempty"` // noms du site que le certificat actuel ne couvre pas
	Listen  []string `json:"listen"`
	DER     []byte   `json:"der,omitempty"`
	KeyType string   `json:"keyType,omitempty"`

	Cert     string `json:"cert"` // fichiers actuels
	Key      string `json:"key"`
	Chain    string `json:"chain,omitempty"`
	NewCert  string `json:"newCert,omitempty"`
	NewKey   string `json:"newKey,omitempty"`
	NewChain string `json:"newChain,omitempty"`
	Edits    []Edit `json:"edits,omitempty"`
}

// Edit est une ligne de configuration à changer.
type Edit struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Before string `json:"before"`
	After  string `json:"after"`
}

// Certbot est un certificat suivi par Certbot sur la machine, avec les fichiers qui l'utilisent encore.
type Certbot struct {
	Name   string   `json:"name"`
	UsedBy []string `json:"usedBy"`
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
