package server

import (
	"bytes"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAgentDownload(t *testing.T) {
	_, c := newTest(t)
	saved := agentBinaries
	defer func() { agentBinaries = saved }()
	data := bytes.Repeat([]byte("agent"), 1000)
	agentBinaries = func() map[string]*agentBinary {
		return map[string]*agentBinary{"linux-amd64": {"linux-amd64", "certagent", data, "abc123"}}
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

	own := enrollCommands("https://c:8443", "TOK", "ff")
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
	if x := enrollCommands("https://c", "TOK", "")["linux-amd64"]["server"]; strings.Contains(x, "-fsSLk") || strings.Contains(x, "no-check") || strings.Contains(x, "--ca-sha256") {
		t.Error(x)
	}
}
