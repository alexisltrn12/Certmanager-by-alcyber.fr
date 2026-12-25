package server

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"certmanager/internal/proto"
	"certmanager/internal/signing"
)

//go:embed agents
var agentsFS embed.FS

const releasesURL = "https://github.com/alexisltrn12/Certmanager-by-alcyber.fr/releases"

type agentBinary struct {
	id, file string // id : système et processeur, comme dans les archives publiées
	data     []byte
	sum      string
	sig      string // vide si l'agent n'est pas signé par une clé reconnue
}

// agentBinaries renvoie les agents contenus dans ce programme : aucun s'il a été compilé sans build.sh.
var agentBinaries = sync.OnceValue(func() map[string]*agentBinary {
	out := map[string]*agentBinary{}
	for id, file := range map[string]string{"linux-amd64": "certagent", "linux-arm64": "certagent", "windows-amd64": "certagent.exe"} {
		if data, err := agentsFS.ReadFile("agents/" + id); err == nil {
			h := sha256.Sum256(data)
			b := &agentBinary{id: id, file: file, data: data, sum: hex.EncodeToString(h[:])}
			if sig, err := agentsFS.ReadFile("agents/" + id + ".sig"); err == nil && signing.Verify(proto.AgentVersion, id, b.sum, string(sig)) {
				b.sig = strings.TrimSpace(string(sig))
			}
			out[id] = b
		}
	}
	return out
})

// agentDownload est accessible sans connexion : l'agent est public et ne contient aucun secret,
// et la machine à relier n'a pas de session.
func (s *Server) agentDownload(w http.ResponseWriter, r *http.Request) {
	b := agentBinaries()[r.PathValue("platform")]
	if b == nil {
		http.NotFound(w, r)
		return
	}
	// Le délai normal est trop court pour un fichier de plusieurs Mo sur une liaison lente.
	http.NewResponseController(w).SetWriteDeadline(time.Now().Add(15 * time.Minute))
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", `attachment; filename="`+b.file+`"`)
	h.Set("ETag", `"`+b.sum+`"`)
	h.Set("Cache-Control", "no-cache")
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(b.data))
}

type agentFileView struct {
	Path   string `json:"path"`
	File   string `json:"file"`
	Size   int    `json:"size"`
	SHA256 string `json:"sha256"`
	Update string `json:"update"` // commande qui met à jour une machine déjà reliée
}

func (s *Server) agentFiles() map[string]any {
	files := map[string]agentFileView{}
	for id, b := range agentBinaries() {
		files[id] = agentFileView{"/agent/v1/download/" + id, b.file, len(b.data), b.sum, fromServer(b, s.publicURL(), "", s.tls.caFingerprint(), "install")}
	}
	return map[string]any{"version": proto.AgentVersion, "files": files, "github": releasesURL + "/tag/v" + proto.AgentVersion}
}

// commandSet contient, pour chaque système, les commandes à lancer. Outside est nil si le port extérieur est fermé.
type commandSet struct {
	Inside  map[string]map[string]string `json:"inside"`
	Outside map[string]map[string]string `json:"outside"`
}

// commands prépare les mêmes commandes pour les deux adresses du serveur. Leur code est le même : il sert où l'on veut.
func (s *Server) commands(args func(server string) string, tokenHash string) commandSet {
	ca, in := s.tls.caFingerprint(), s.publicURL()
	out := commandSet{Inside: agentCommands(in, "", ca, args(in))}
	if o := s.store.View().Outside; o != nil {
		out.Outside = agentCommands(o.url(), downloadCode(tokenHash), ca, args(o.url()))
	}
	return out
}

// agentCommands récupère l'agent, le lance avec args, puis l'installe. code autorise le téléchargement depuis l'extérieur.
// ca est vide si le serveur présente un certificat que les machines reconnaissent déjà.
func agentCommands(server, code, ca, args string) map[string]map[string]string {
	if ca != "" {
		args += " --ca-sha256 " + ca
	}
	out := map[string]map[string]string{}
	for _, id := range []string{"linux-amd64", "linux-arm64", "windows-amd64"} {
		zip := releasesURL + "/download/v" + proto.AgentVersion + "/certmanager-" + id + ".zip"
		b, c := agentBinaries()[id], map[string]string{}
		if id == "windows-amd64" {
			run := `.\certagent.exe ` + args + "\n" + `if ($?) { .\certagent.exe install }`
			c["file"] = run
			c["github"] = "cd $env:TEMP\ncurl.exe -fsSL -o certmanager.zip " + zip +
				"\nExpand-Archive -Force certmanager.zip .\ncd windows-amd64\n" + run
			if b != nil {
				c["server"] = fromServer(b, server, code, ca, args, "install")
			}
		} else {
			run := "sudo ./certagent " + args + " && sudo ./certagent install"
			c["file"] = "chmod +x certagent && " + run
			c["github"] = fetch(zip, "certmanager.zip", false) + " && unzip -oq certmanager.zip && cd " + id + " && chmod +x certagent && " + run
			if b != nil {
				c["server"] = fromServer(b, server, code, ca, args, "install")
			}
		}
		out[id] = c
	}
	return out
}

// fetch télécharge url dans file, avec curl ou wget selon ce que la machine possède.
func fetch(url, file string, insecure bool) string {
	curl, wget := "curl -fsSL", "wget -q"
	if insecure {
		curl, wget = "curl -fsSLk", "wget -q --no-check-certificate"
	}
	return "(" + curl + " -o " + file + " " + url + " || " + wget + " -O " + file + " " + url + ")"
}

// fromServer prend l'agent sur ce serveur, puis lance ses commandes l'une après l'autre.
// Si la machine ne connaît pas l'autorité du serveur (ca), c'est l'empreinte du fichier,
// vérifiée avant de le lancer, qui garantit le téléchargement.
func fromServer(b *agentBinary, server, code, ca string, cmds ...string) string {
	url := server + "/agent/v1/download/" + b.id
	if code != "" {
		url += "/" + code
	}
	if b.id == "windows-amd64" {
		curl := "curl.exe -fsSL"
		if ca != "" {
			curl += "k"
		}
		return "cd $env:TEMP\n" + curl + " -o certagent.exe " + url +
			"\nif ((Get-FileHash certagent.exe).Hash -eq '" + b.sum + "') {\n  .\\certagent.exe " + strings.Join(cmds, "\n  if ($?) { .\\certagent.exe ") +
			strings.Repeat(" }", len(cmds)-1) + "\n} else { Write-Host 'Fichier incomplet ou modifié : rien n''a été lancé.' }"
	}
	return fetch(url, "certagent", ca != "") + " && echo '" + b.sum + "  certagent' | sha256sum -c && chmod +x certagent && sudo ./certagent " +
		strings.Join(cmds, " && sudo ./certagent ")
}

// ---- Mise à jour des agents ----

func (a *Agent) binary() *agentBinary { return agentBinaries()[a.OS+"-"+a.Arch] }

// upgrade dit comment passer cet agent à la version contenue dans ce serveur.
func upgrade(a *Agent) string {
	b := a.binary()
	switch {
	case b == nil || !signing.Newer(proto.AgentVersion, a.Version):
		return ""
	case b.sig != "" && atLeast(a.Version, 1, 9):
		return "auto"
	}
	return "manual"
}

// agentUpdate demande la mise à jour des agents choisis. Chacun s'en charge à son prochain passage.
func (s *Server) agentUpdate(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct{ IDs []string }
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	var names []string
	err := s.store.Update(func(d *DB) error {
		for _, id := range slices.Compact(slices.Sorted(slices.Values(in.IDs))) {
			if a := d.Agents[id]; a != nil && upgrade(a) == "auto" {
				a.Update = &AgentUpdate{ID: newID(), Version: proto.AgentVersion, At: time.Now().UTC()}
				names = append(names, a.Name)
			}
		}
		if len(names) == 0 {
			return bad("aucun de ces agents ne peut se mettre à jour seul")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		s.eventBy(r, "info", "Mise à jour de l'agent de %s en version %s demandée", n, proto.AgentVersion)
	}
	return nil, nil
}

// updated tient compte de la version et de l'échec annoncés par l'agent.
// Elle renvoie la mise à jour qui vient de se terminer, sinon nil.
func (a *Agent) updated(failure *proto.UpdateFailure) *AgentUpdate {
	u := a.Update
	switch {
	case u == nil:
	case !signing.Newer(u.Version, a.Version):
		a.Update = nil
		return u
	case failure != nil && failure.ID == u.ID && !u.Failed:
		u.Failed, u.Message = true, clip(failure.Message, 4000)
		return u
	}
	return nil
}

// offer propose à l'agent la mise à jour demandée. Si le serveur a changé de version depuis,
// c'est la sienne qui compte : il ne contient que celle-là.
func offer(a *Agent) *proto.Update {
	if a == nil || a.Update == nil || a.Update.Failed || upgrade(a) != "auto" {
		return nil
	}
	b := a.binary()
	return &proto.Update{ID: a.Update.ID, Version: proto.AgentVersion, SHA256: b.sum, Signature: b.sig}
}
