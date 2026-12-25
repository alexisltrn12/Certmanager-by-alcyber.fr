package agent

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf16"

	"certmanager/internal/pki"
	"certmanager/internal/proto"
)

//go:embed windows.ps1
var psScript string

const openNow = 0

func inode(os.FileInfo) uint64 { return 0 }

// Les droits viennent du dossier parent (héritage des ACL).
func sameOwner(os.FileInfo, string) func(*os.File) error { return nil }

func ownerFunc(owner, group string) (func(*os.File) error, error) {
	if owner != "" || group != "" {
		return nil, errors.New("propriétaire et groupe ne s'appliquent pas sous Windows : réglez les droits du dossier")
	}
	return nil, nil
}

func builtinHook(kind string) (Hook, error) {
	return Hook{}, fmt.Errorf("sous Windows, définissez dans agent.json l'action qui recharge %s et choisissez-la dans le déploiement", kind)
}

// powershell exécute windows.ps1. Les valeurs passent par des variables
// d'environnement, jamais dans le texte du script.
func powershell(ctx context.Context, action string, env ...string) (string, error) {
	out, err := powershellFull(ctx, action, env...)
	return tail(out), err
}

func powershellFull(ctx context.Context, action string, env ...string) (string, error) {
	u := utf16.Encode([]rune("$ProgressPreference='SilentlyContinue'\n" + psScript))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	exe := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	out, err := runFull(ctx, []string{exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-OutputFormat", "Text", "-EncodedCommand",
		base64.StdEncoding.EncodeToString(b)}, append(env, "CM_ACTION="+action)...)
	if err != nil {
		return "", fmt.Errorf("PowerShell (%s) : %s", action, tail(out))
	}
	return strings.TrimSpace(out), nil
}

func (c *Config) applyWindows(ctx context.Context, d proto.Deployment, b *proto.Bundle, m *pki.Material) (string, error) {
	hook, err := c.hookFor("winstore", d.Params["hook"])
	if err != nil {
		return "", err
	}
	// PFX temporaire, dans un dossier réservé à SYSTEM, avec un mot de passe à usage unique.
	pw := make([]byte, 24)
	rand.Read(pw)
	pass := base64.RawURLEncoding.EncodeToString(pw)
	pfx, err := pki.EncodePFX(m, pass)
	if err != nil {
		return "", err
	}
	f, err := os.CreateTemp(c.dir, "import-*.pfx")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(pfx)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	thumb := pki.SHA1(m.Leaf)
	env := []string{"CM_PFX=" + f.Name(), "CM_PFX_PASSWORD=" + pass, "CM_THUMBPRINT=" + thumb,
		"CM_SITE=" + d.Params["site"], "CM_PORT=" + d.Params["port"], "CM_HOST=" + d.Params["host"]}
	if _, err := powershell(ctx, "import", env...); err != nil {
		return "", err
	}
	msg := "certificat ajouté au magasin Windows"
	prev := ""
	switch d.Kind {
	case "iis", "rdp":
		out, err := powershell(ctx, d.Kind, env...)
		if err != nil {
			return "", err
		}
		// Le script annonce l'empreinte précédente, pour le retour arrière.
		for _, l := range strings.Split(out, "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(l), "PREVIOUS="); ok {
				prev = v
			}
		}
		msg += map[string]string{"iis": ", site " + d.Params["site"] + " mis à jour", "rdp": ", Bureau à distance mis à jour"}[d.Kind]
	default:
		if len(hook.Reload) > 0 {
			hookEnv := []string{"CERT_NAME=" + b.Name, "CERT_THUMBPRINT=" + thumb, "CERT_FINGERPRINT=" + b.Fingerprint, "CERT_DOMAINS=" + strings.Join(b.Domains, ",")}
			if len(hook.Test) > 0 {
				if _, err := run(ctx, hook.Test, hookEnv...); err != nil {
					return "", err
				}
			}
			if _, err := run(ctx, hook.Reload, hookEnv...); err != nil {
				return "", err
			}
			msg += ", action " + d.Params["hook"] + " exécutée"
		}
	}
	if v := d.Params["verify"]; v != "" {
		name := d.Params["host"]
		if name == "" {
			name = b.Domains[0]
		}
		if err := verifyTLS(ctx, v, b.Fingerprint, name); err != nil {
			if d.Kind == "iis" && prev != "" {
				rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
				defer cancel()
				if _, e := powershell(rctx, "iis", append(env, "CM_THUMBPRINT="+prev)...); e != nil {
					return "", fmt.Errorf("%w. ATTENTION, le retour à l'ancien certificat a aussi échoué : %v", err, e)
				}
				return "", fmt.Errorf("%w. L'ancien certificat a été remis en place", err)
			}
			return "", err
		}
		msg += ", certificat vérifié sur " + v
	}
	return msg, nil
}
