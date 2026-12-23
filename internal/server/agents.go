package server

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"net/http"
	"sync"
	"time"

	"certmanager/internal/proto"
)

//go:embed agents
var agentsFS embed.FS

const releasesURL = "https://github.com/alexisltrn12/Certmanager-by-alcyber.fr/releases"

type agentBinary struct {
	id, file string // id : système et processeur, comme dans les archives publiées
	data     []byte
	sum      string
}

// agentBinaries renvoie les agents contenus dans ce programme : aucun s'il a été compilé sans build.sh.
var agentBinaries = sync.OnceValue(func() map[string]*agentBinary {
	out := map[string]*agentBinary{}
	for id, file := range map[string]string{"linux-amd64": "certagent", "linux-arm64": "certagent", "windows-amd64": "certagent.exe"} {
		if data, err := agentsFS.ReadFile("agents/" + id); err == nil {
			h := sha256.Sum256(data)
			out[id] = &agentBinary{id, file, data, hex.EncodeToString(h[:])}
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
}

func agentFiles() map[string]any {
	files := map[string]agentFileView{}
	for id, b := range agentBinaries() {
		files[id] = agentFileView{"/agent/v1/download/" + id, b.file, len(b.data), b.sum}
	}
	return map[string]any{"version": proto.AgentVersion, "files": files, "github": releasesURL + "/tag/v" + proto.AgentVersion}
}

// enrollCommands prépare, pour chaque système, les commandes qui récupèrent l'agent puis relient la machine.
// ca est vide si le serveur présente un certificat que les machines reconnaissent déjà.
func enrollCommands(server, token, ca string) map[string]map[string]string {
	args := "enroll --server " + server + " --token " + token
	curl, wget := "curl -fsSL", "wget -q"
	if ca != "" {
		args += " --ca-sha256 " + ca
		// La machine ne connaît pas encore l'autorité du serveur : c'est l'empreinte
		// du fichier, vérifiée avant de le lancer, qui garantit le téléchargement.
		curl, wget = "curl -fsSLk", "wget -q --no-check-certificate"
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
				c["server"] = "cd $env:TEMP\n" + curl[:4] + ".exe" + curl[4:] + " -o certagent.exe " + server + "/agent/v1/download/" + id +
					"\nif ((Get-FileHash certagent.exe).Hash -eq '" + b.sum + "') {\n  " +
					`.\certagent.exe ` + args + "\n  if ($?) { .\\certagent.exe install }\n} else { Write-Host 'Fichier incomplet ou modifié : rien n''a été lancé.' }"
			}
		} else {
			run := "sudo ./certagent " + args + " && sudo ./certagent install"
			fetch := func(url, file, k, w string) string {
				return "(" + k + " -o " + file + " " + url + " || " + w + " -O " + file + " " + url + ")"
			}
			c["file"] = "chmod +x certagent && " + run
			c["github"] = fetch(zip, "certmanager.zip", "curl -fsSL", "wget -q") + " && unzip -oq certmanager.zip && cd " + id + " && chmod +x certagent && " + run
			if b != nil {
				c["server"] = fetch(server+"/agent/v1/download/"+id, "certagent", curl, wget) +
					" && echo '" + b.sum + "  certagent' | sha256sum -c && chmod +x certagent && " + run
			}
		}
		out[id] = c
	}
	return out
}
