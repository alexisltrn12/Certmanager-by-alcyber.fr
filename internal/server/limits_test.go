package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
)

func TestRealIP(t *testing.T) {
	proxies := []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32"), netip.MustParsePrefix("10.9.0.0/16")}
	for _, x := range []struct{ peer, forwarded, want string }{
		{"203.0.113.5:1", "", "203.0.113.5"},
		{"203.0.113.5:1", "1.2.3.4", "203.0.113.5"}, // pas un proxy déclaré
		{"10.0.0.1:1", "", "10.0.0.1"},
		{"10.0.0.1:1", "203.0.113.5", "203.0.113.5"},
		{"[::ffff:10.0.0.1]:1", "203.0.113.5", "203.0.113.5"},
		{"10.0.0.1:1", "1.2.3.4, 203.0.113.5", "203.0.113.5"}, // début écrit par le visiteur
		{"10.0.0.1:1", "1.2.3.4, 203.0.113.5, 10.9.1.1", "203.0.113.5"},
		{"10.0.0.1:1", "1.2.3.4, n'importe quoi", "10.0.0.1"},
		{"10.0.0.1:1", "2001:db8::1", "2001:db8::1"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = x.peer
		if x.forwarded != "" {
			r.Header.Set("X-Forwarded-For", x.forwarded)
		}
		if got := realIP(r, proxies); got != x.want {
			t.Errorf("%s, %q : %s au lieu de %s", x.peer, x.forwarded, got, x.want)
		}
	}
}

func TestTrustedProxiesConfig(t *testing.T) {
	for v, ok := range map[string]bool{"192.0.2.1": true, "192.0.2.0/24": true, "::1": true, "nginx": false, "0.0.0.0/0": false} {
		p := filepath.Join(t.TempDir(), "server.json")
		os.WriteFile(p, []byte(`{"hostnames":["a.fr"],"trusted_proxies":["`+v+`"]}`), 0o600)
		if c, err := LoadConfig(p); (err == nil) != ok || ok && len(c.proxies) != 1 {
			t.Errorf("%s : %v", v, err)
		}
	}
}

func loginFrom(h http.Handler, peer, forwarded, login, pw string) int {
	b, _ := json.Marshal(map[string]string{"login": login, "password": pw})
	r := httptest.NewRequest("POST", "/api/login", bytes.NewReader(b))
	r.RemoteAddr = peer
	r.Header.Set("X-Certmanager", "1")
	if forwarded != "" {
		r.Header.Set("X-Forwarded-For", forwarded)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}

// Derrière un proxy déclaré, un visiteur qui se trompe ne bloque que lui.
func TestLimitBehindProxy(t *testing.T) {
	s, c := newTest(t)
	s.cfg.proxies = []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32")}
	for i := range maxFailures {
		if code := loginFrom(c.h, "10.0.0.1:1", fmt.Sprintf("1.1.1.%d, 203.0.113.5", i), "", "faux"); code != 403 {
			t.Fatal(code)
		}
	}
	if code := loginFrom(c.h, "10.0.0.1:1", "9.9.9.9, 203.0.113.5", "", testPw); code != 429 {
		t.Error("limite contournée en inventant une adresse", code)
	}
	if code := loginFrom(c.h, "10.0.0.1:1", "198.51.100.7", "", testPw); code != 200 {
		t.Error("un autre visiteur est bloqué", code)
	}
}

func TestLimitIPv6(t *testing.T) {
	_, c := newTest(t)
	for i := range maxFailures {
		loginFrom(c.h, fmt.Sprintf("[2001:db8::%d]:1", i+1), "", "", "faux")
	}
	if code := loginFrom(c.h, "[2001:db8::ffff]:1", "", "", testPw); code != 429 {
		t.Error("limite contournée en changeant d'adresse dans le même réseau", code)
	}
	if code := loginFrom(c.h, "[2001:db8:0:1::1]:1", "", "", testPw); code != 200 {
		t.Error("un autre réseau est bloqué", code)
	}
}

// Sans code valide, l'enrôlement ne doit ni attendre la base ni la réécrire.
func TestEnrollRefusedWithoutLock(t *testing.T) {
	s, c := newTest(t)
	s.store.mu.RLock() // une écriture resterait bloquée ici
	done := make(chan int, 1)
	go func() {
		code, _ := (&testClient{t: t, h: c.h}).call("POST", "/agent/v1/enroll", map[string]any{"token": "faux", "name": "x", "os": "linux"})
		done <- code
	}()
	select {
	case code := <-done:
		if code != 403 {
			t.Error(code)
		}
	case <-time.After(5 * time.Second):
		t.Error("l'enrôlement refusé attend un accès en écriture à la base")
	}
	s.store.mu.RUnlock()
}

// fakeLDAP connaît alice, membre du groupe, et compte les mots de passe essayés pour elle.
func fakeLDAP(t *testing.T, tries *atomic.Int32) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	const dn = "uid=alice,dc=exemple,dc=fr"
	serve := func(c net.Conn) {
		defer c.Close()
		for {
			p, err := ber.ReadPacket(c)
			if err != nil || len(p.Children) < 2 {
				return
			}
			op := p.Children[1]
			send := func(tag ber.Tag, code int, kids ...*ber.Packet) {
				m := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
				m.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, p.Children[0].Value, ""))
				o := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
				if kids == nil {
					kids = []*ber.Packet{ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, ""), str(""), str("")}
				}
				for _, k := range kids {
					o.AppendChild(k)
				}
				m.AppendChild(o)
				c.Write(m.Bytes())
			}
			switch op.Tag {
			case 0: // bind
				code := 0
				if op.Children[1].Value == dn {
					tries.Add(1)
					if op.Children[2].Data.String() != "bon" {
						code = 49
					}
				}
				send(1, code)
			case 3: // recherche
				if base := fmt.Sprint(op.Children[0].Value); base != "dc=exemple,dc=fr" || strings.Contains(string(op.Bytes()), "alice") {
					send(4, 0, str(dn), ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, ""))
				}
				send(5, 0)
			default:
				return
			}
		}
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func str(s string) *ber.Packet {
	return ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, s, "")
}

// Changer d'adresse IP ne donne pas d'essais en plus sur un compte de l'annuaire.
func TestLimitLDAPAccount(t *testing.T) {
	s, c := newTest(t)
	var tries atomic.Int32
	port := fakeLDAP(t, &tries)
	s.store.Update(func(d *DB) error {
		d.LDAP = &LDAPSettings{Kind: "ldap", Host: "127.0.0.1", Port: port, Security: "none", BaseDN: "dc=exemple,dc=fr", GroupDN: "cn=admins,dc=exemple,dc=fr"}
		return nil
	})
	from := func(i int, login, pw string) int {
		return loginFrom(c.h, fmt.Sprintf("198.51.100.%d:1", i), "", login, pw)
	}
	if code := from(1, "alice", "bon"); code != 200 {
		t.Fatal("connexion normale refusée", code)
	}
	tries.Store(0)
	for i := range 12 {
		if code := from(10+i, "alice", "faux"); code != 403 {
			t.Fatal(code)
		}
	}
	if n := tries.Load(); n != maxFailures {
		t.Errorf("%d mots de passe transmis à l'annuaire au lieu de %d", n, maxFailures)
	}
	if code := from(50, "ALICE", "bon"); code != 403 {
		t.Error("compte suspendu mais connexion acceptée", code)
	}
	if code := loginFrom(c.h, "198.51.100.60:1", "", "", testPw); code != 200 {
		t.Error("le compte administrateur local doit rester utilisable", code)
	}
}
