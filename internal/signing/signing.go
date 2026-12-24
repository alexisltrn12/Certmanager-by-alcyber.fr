// Package signing vérifie que les programmes proposés en mise à jour viennent bien de l'auteur du projet.
// La clé privée ne sert qu'à la publication : le serveur central ne l'a jamais.
package signing

import (
	"bytes"
	"crypto/ed25519"
	_ "embed"
	"encoding/base64"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

//go:embed release.pub
var releasePub string

// Keys sont les clés acceptées par ce programme. Les tests les remplacent.
var Keys = ParseKeys(releasePub)

var sshPrefix = []byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20")

// ParseKeys lit des clés au format OpenSSH et ignore les autres lignes.
func ParseKeys(text string) []ed25519.PublicKey {
	var out []ed25519.PublicKey
	for _, l := range strings.Split(text, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || f[0] != "ssh-ed25519" {
			continue
		}
		b, err := base64.StdEncoding.DecodeString(f[1])
		if key, ok := bytes.CutPrefix(b, sshPrefix); err == nil && ok && len(key) == ed25519.PublicKeySize {
			out = append(out, key)
		}
	}
	return out
}

// DockerImage prend la place du système pour signer l'empreinte de l'image Docker. Les programmes du serveur sont signés
// sous leur nom suivi du système, comme « certserver-linux-amd64 », et les agents sous le système seul.
const DockerImage = "docker-image"

// message lie la signature à la version et au système : un fichier signé ne peut pas passer pour un autre.
func message(version, platform, sha256 string) []byte {
	return fmt.Appendf(nil, "certmanager-agent\n%s\n%s\n%s\n", version, platform, sha256)
}

func Sign(key ed25519.PrivateKey, version, platform, sha256 string) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(key, message(version, platform, sha256)))
}

func Verify(version, platform, sha256, signature string) bool {
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(signature))
	if err != nil {
		return false
	}
	for _, k := range Keys {
		if ed25519.Verify(k, message(version, platform, sha256), sig) {
			return true
		}
	}
	return false
}

var versionRe = regexp.MustCompile(`^(\d{1,6})\.(\d{1,6})\.(\d{1,6})$`)

// Newer dit si la version a est plus récente que b. Une version mal écrite ne l'est jamais.
func Newer(a, b string) bool {
	x, y := versionRe.FindStringSubmatch(a), versionRe.FindStringSubmatch(b)
	if x == nil || y == nil {
		return false
	}
	for i := 1; i <= 3; i++ {
		m, _ := strconv.Atoi(x[i])
		n, _ := strconv.Atoi(y[i])
		if m != n {
			return m > n
		}
	}
	return false
}
