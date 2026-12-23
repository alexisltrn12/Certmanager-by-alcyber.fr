//go:build linux

package agent

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"

	"certmanager/internal/pki"
	"certmanager/internal/proto"
)

// serve ouvre un service TLS local.
func serve(t *testing.T, conf *tls.Config) string {
	t.Helper()
	l, err := tls.Listen("tcp", "127.0.0.1:0", conf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(io.Discard, c); c.Close() }()
		}
	}()
	return l.Addr().String()
}

func pair(t *testing.T) (tls.Certificate, *proto.Bundle, *pki.Material) {
	b, m := bundle(t)
	c, err := tls.X509KeyPair([]byte(b.LeafPEM), []byte(b.KeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	return c, b, m
}

func TestScan(t *testing.T) {
	dir := t.TempDir()
	site, b, m := pair(t)
	other, _, m2 := pair(t)
	ca, _, _ := pki.NewCA("Autorité")
	os.WriteFile(filepath.Join(dir, "site.pem"), []byte(b.KeyPEM+b.LeafPEM+pki.CertPEM(ca)), 0o600)
	os.WriteFile(filepath.Join(dir, "ca.crt"), []byte(pki.CertPEM(ca)), 0o600)
	os.Symlink(filepath.Join(dir, "site.pem"), filepath.Join(dir, "lien.crt"))
	os.WriteFile(filepath.Join(dir, "note.txt"), []byte(pki.CertPEM(m2.Leaf)), 0o600)

	f := &findings{certs: map[string]*proto.FoundCert{}}
	scanFiles(context.Background(), f, []string{dir, dir, filepath.Join(dir, "absent")})
	if len(f.order) != 1 || f.order[0] != pki.SHA256(m.Leaf) || len(f.certs[f.order[0]].Places) != 2 {
		t.Fatalf("fichiers : %v", f.order)
	}

	// Un service qui répond selon le nom, un autre qui exige un nom, un troisième un certificat client.
	bySNI := serve(t, &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if h.ServerName == "a.test" {
			return &site, nil
		}
		return &other, nil
	}})
	strict := serve(t, &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if h.ServerName == "a.test" {
			return &site, nil
		}
		return nil, io.EOF
	}})
	mutual := serve(t, &tls.Config{Certificates: []tls.Certificate{other}, ClientAuth: tls.RequireAnyClientCert, MaxVersion: tls.VersionTLS12})
	plain, _ := net.Listen("tcp", "127.0.0.1:0")
	defer plain.Close()
	go func() {
		for {
			c, err := plain.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("bonjour\r\n"))
			c.Close()
		}
	}()
	var ls []listener
	for _, a := range []string{bySNI, strict, mutual, plain.Addr().String()} {
		ls = append(ls, listener{addr: a, label: a})
	}
	f.probe(context.Background(), ls)
	has := func(m *pki.Material, where string) bool {
		x := f.certs[pki.SHA256(m.Leaf)]
		for _, p := range x.Places {
			if p.Kind == "port" && p.Where == where {
				return true
			}
		}
		return false
	}
	if len(f.order) != 2 || !has(m, bySNI) || !has(m2, bySNI) || !has(m, strict) || !has(m2, mutual) {
		t.Errorf("ports : %+v", f.certs)
	}
}

func TestParseProcNet(t *testing.T) {
	const text = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 111 1
   1: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 222 1
   2: 0100007F:1F90 0100007F:C350 01 00000000:00000000 00:00000000 00000000     0        0 333 1
   3: 00000000000000000000000001000000:0277 00000000000000000000000000000000:0000 0A 0:0 00:0 0 0 0 444 1`
	got := parseProcNet(text, map[string]string{"222": "nginx"})
	want := []listener{{"127.0.0.1:8080", "127.0.0.1:8080", ""}, {"127.0.0.1:443", "port 443", "nginx"}, {"[::1]:631", "[::1]:631", ""}}
	if len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Errorf("%+v", got)
	}
}
