package server

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"certmanager/internal/proto"
)

// Contrôle fait avant de programmer une installation, avec ce que l'agent a annoncé à son dernier passage.
// Ces données ont jusqu'à une minute : l'interface prévient, mais laisse installer quand même.

type problem struct {
	Text    string `json:"text"`
	Command string `json:"command,omitempty"`
}

func clipTarget(t *proto.Target) *proto.Target {
	if t == nil {
		return nil
	}
	out := &proto.Target{Services: map[string]string{}, Allowed: clipAll(t.Allowed, 100, 400), Dirs: clipAll(t.Dirs, proto.MaxDirs, 400),
		More: t.More || len(t.Dirs) > proto.MaxDirs, Packages: clip(t.Packages, 20)}
	for _, k := range []string{"nginx", "apache", "haproxy", "iis"} {
		if v, ok := t.Services[k]; ok {
			out.Services[k] = clip(v, 300)
		}
	}
	return out
}

const missingService = "introuvable sur ce serveur"

var plainPath = regexp.MustCompile(`^[A-Za-z0-9._/+-]+$`)

func shellPath(p string, windows bool) string {
	if windows {
		return "'" + strings.ReplaceAll(p, "'", "''") + "'"
	}
	if plainPath.MatchString(p) {
		return p
	}
	return "'" + strings.ReplaceAll(p, "'", `'\''`) + "'"
}

func installCommand(a *Agent, kind string) string {
	if a.OS == "windows" {
		if kind == "iis" {
			return "Install-WindowsFeature Web-Server -IncludeManagementTools"
		}
		return ""
	}
	pkg := kind
	if kind == "apache" {
		pkg = map[string]string{"dnf": "httpd"}[a.Target.Packages]
		if pkg == "" {
			pkg = "apache2"
		}
	}
	switch a.Target.Packages {
	case "apt":
		return "sudo apt update && sudo apt install -y " + pkg
	case "dnf":
		return "sudo dnf install -y " + pkg + " && sudo systemctl enable --now " + pkg
	case "zypper":
		return "sudo zypper install -y " + pkg + " && sudo systemctl enable --now " + pkg
	}
	return ""
}

func checkTarget(a *Agent, kind string, params map[string]string) []problem {
	out := []problem{}
	if a == nil || a.Target == nil { // agent d'avant la 1.19
		return out
	}
	t, win := a.Target, a.OS == "windows"
	if msg := t.Services[kind]; msg != "" && params["hook"] == "" {
		p := problem{Text: msg}
		if strings.HasSuffix(msg, missingService) {
			p.Command = installCommand(a, kind)
		}
		out = append(out, p)
	}
	norm := func(p string) string {
		if win {
			p = strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
		}
		return path.Clean(p)
	}
	has := func(list []string, dir string) bool {
		return slices.ContainsFunc(list, func(x string) bool { return norm(x) == dir })
	}
	seen := map[string]bool{}
	for _, k := range []string{"cert_path", "key_path", "chain_path", "combined_path", "p12_path"} {
		p := params[k]
		if p == "" {
			continue
		}
		dir := norm(path.Dir(norm(p)))
		if seen[dir] || has(t.Dirs, dir) {
			continue
		}
		seen[dir] = true
		inside := slices.ContainsFunc(t.Allowed, func(r string) bool {
			r = norm(r)
			return dir == r || strings.HasPrefix(dir, strings.TrimSuffix(r, "/")+"/")
		})
		if !inside {
			out = append(out, problem{Text: fmt.Sprintf("%s est hors des dossiers autorisés (allowed_paths dans agent.json)", p)})
			continue
		}
		if t.More {
			continue // la liste de l'agent est incomplète : on ne peut rien affirmer
		}
		// Le dossier est repris tel qu'il a été saisi, sans changer les majuscules.
		i := strings.LastIndexAny(p, `/\`)
		if !win {
			i = strings.LastIndex(p, "/")
		}
		shown := p[:max(i, 0)]
		cmd := "sudo mkdir -p " + shellPath(shown, false)
		if win {
			cmd = "New-Item -ItemType Directory -Force -Path " + shellPath(shown, true)
		}
		out = append(out, problem{Text: fmt.Sprintf("le dossier de %s n'existe pas", p), Command: cmd})
	}
	return out
}
