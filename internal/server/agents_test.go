package server

import (
	"bytes"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"certmanager/internal/proto"
)

func TestAgentDownload(t *testing.T) {
	_, c := newTest(t)
	saved := agentBinaries
	defer func() { agentBinaries = saved }()
	data := bytes.Repeat([]byte("agent"), 1000)
	agentBinaries = func() map[string]*agentBinary {
		return map[string]*agentBinary{"linux-amd64": {id: "linux-amd64", file: "certagent", data: data, sum: "abc123"}}
	}
	get := func(p string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		c.h.ServeHTTP(w, httptest.NewRequest("GET", "/agent/v1/download/"+p, nil))
		return w
	}
	if w := get("linux-amd64"); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), data) || !strings.Contains(w.Header().Get("Content-Disposition"), `"certagent"`) {
		t.Error(w.Code, w.Header())
	}
	for _, p := range []string{"windows-amd64", "LISEZMOI.txt", "..%2Fweb%2Fapp.js"} {
		if w := get(p); w.Code != 404 {
			t.Errorf("%s : %d", p, w.Code)
		}
	}

	own := agentCommands("https://c:8443", "", "ff", "enroll --token TOK")
	if x := own["linux-amd64"]["server"]; !strings.Contains(x, "-fsSLk") || !strings.Contains(x, "'abc123  certagent' | sha256sum -c && ") || !strings.Contains(x, "--ca-sha256 ff") {
		t.Error(x)
	}
	if own["windows-amd64"]["server"] != "" || own["windows-amd64"]["github"] == "" || own["windows-amd64"]["file"] == "" {
		t.Error("agent absent de ce serveur : seuls GitHub et le fichier doivent être proposés")
	}
	for _, x := range own {
		if strings.Contains(x["github"], "-fsSLk") || strings.Contains(x["github"], "no-check") {
			t.Error("GitHub doit être vérifié normalement")
		}
	}
	// Certificat déjà reconnu par les machines : la vérification TLS reste active.
	if x := agentCommands("https://c", "", "", "enroll --token TOK")["linux-amd64"]["server"]; strings.Contains(x, "-fsSLk") || strings.Contains(x, "no-check") || strings.Contains(x, "--ca-sha256") {
		t.Error(x)
	}
}

func TestAgentUpdate(t *testing.T) {
	s, c := newTest(t)
	saved := agentBinaries
	defer func() { agentBinaries = saved }()
	bins := map[string]*agentBinary{"linux-amd64": {id: "linux-amd64", file: "certagent", sum: "aa", sig: "sig"}, "linux-arm64": {id: "linux-arm64", sum: "bb"}}
	agentBinaries = func() map[string]*agentBinary { return bins }
	s.store.Update(func(d *DB) error {
		for id, x := range map[string][2]string{"a": {"1.9.0", "amd64"}, "vieux": {"1.8.0", "amd64"}, "nonsigne": {"1.9.0", "arm64"}, "ajour": {proto.AgentVersion, "amd64"}, "inconnu": {"1.9.0", "riscv64"}} {
			d.Agents[id] = &Agent{ID: id, Name: id, OS: "linux", Version: x[0], Arch: x[1], SecretHash: hashToken("s"), LastSeen: time.Now()}
		}
		d.Agents["a"].Version = "1.9.0-ancien" // illisible : jamais proposé
		return nil
	})
	if u := upgrade(s.store.View().Agents["a"]); u != "" {
		t.Error(u)
	}
	for id, want := range map[string]string{"vieux": "manual", "ajour": "", "inconnu": ""} {
		if got := upgrade(s.store.View().Agents[id]); got != want {
			t.Errorf("%s : %q", id, got)
		}
	}
	if code, _ := c.call("POST", "/api/agents/update", map[string]any{"ids": []string{"vieux", "ajour", "absent"}}); code != 400 {
		t.Error("ces agents ne peuvent pas se mettre à jour seuls :", code)
	}

	// La suite se joue entre deux versions : l'agent annonce une version, la mise à jour en vise une autre.
	pending := func(version string) *Agent {
		return &Agent{Version: version, OS: "linux", Arch: "amd64", Update: &AgentUpdate{ID: "u1", Version: "1.10.0"}}
	}
	a := pending("1.9.0")
	if a.updated(nil) != nil || a.updated(&proto.UpdateFailure{ID: "autre"}) != nil || a.Update.Failed {
		t.Error("rien n'a encore changé")
	}
	if u := a.updated(&proto.UpdateFailure{ID: "u1", Message: "raison"}); u == nil || !a.Update.Failed || a.Update.Message != "raison" {
		t.Error("échec non retenu")
	}
	if a.updated(&proto.UpdateFailure{ID: "u1"}) != nil {
		t.Error("un échec ne doit être annoncé qu'une fois")
	}
	if a = pending("1.10.0"); a.updated(&proto.UpdateFailure{ID: "u1"}) == nil || a.Update != nil {
		t.Error("la version demandée est là : la mise à jour est terminée")
	}
	if a.updated(nil) != nil || offer(a) != nil {
		t.Error("plus rien à faire")
	}
}
