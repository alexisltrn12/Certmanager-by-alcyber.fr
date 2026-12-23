package signing

import (
	"crypto/ed25519"
	"encoding/base64"
	"testing"
)

func TestVerify(t *testing.T) {
	saved := Keys
	defer func() { Keys = saved }()
	pub, key, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	line := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(append(sshPrefix[:len(sshPrefix):len(sshPrefix)], pub...)) + " certmanager\r\n"
	Keys = ParseKeys("# commentaire\nssh-rsa AAAA x\nssh-ed25519 AAAA\n" + line)
	if len(Keys) != 1 {
		t.Fatal("clé non lue")
	}
	sig := Sign(key, "1.9.1", "linux-amd64", "aa")
	if !Verify("1.9.1", "linux-amd64", "aa", sig+"\n") {
		t.Error("signature correcte refusée")
	}
	for _, x := range [][4]string{{"1.9.2", "linux-amd64", "aa", sig}, {"1.9.1", "linux-arm64", "aa", sig}, {"1.9.1", "linux-amd64", "ab", sig},
		{"1.9.1", "linux-amd64", "aa", ""}, {"1.9.1", "linux-amd64", "aa", Sign(other, "1.9.1", "linux-amd64", "aa")}} {
		if Verify(x[0], x[1], x[2], x[3]) {
			t.Error("signature acceptée à tort :", x)
		}
	}
	Keys = nil
	if Verify("1.9.1", "linux-amd64", "aa", sig) {
		t.Error("sans clé, rien ne doit être accepté")
	}
}

func TestNewer(t *testing.T) {
	for _, x := range [][2]string{{"1.9.1", "1.9.0"}, {"1.10.0", "1.9.9"}, {"2.0.0", "1.99.99"}} {
		if !Newer(x[0], x[1]) || Newer(x[1], x[0]) {
			t.Error(x)
		}
	}
	for _, x := range [][2]string{{"1.9.0", "1.9.0"}, {"2.0", "1.0.0"}, {"2.0.0\n", "1.0.0"}, {"", "1.0.0"}, {"v2.0.0", "1.0.0"}} {
		if Newer(x[0], x[1]) {
			t.Error(x)
		}
	}
}

func TestReleaseKey(t *testing.T) {
	if len(ParseKeys(releasePub)) == 0 {
		t.Error("release.pub ne contient aucune clé lisible : aucun agent n'accepterait de mise à jour")
	}
}
