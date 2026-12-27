package server

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// forward imite Docker : ce port de la machine mène à un port du serveur.
func forward(t *testing.T, to string) (port int, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				d, err := net.Dial("tcp", to)
				if err != nil {
					return
				}
				defer d.Close()
				go func() { buf := make([]byte, 4096); pipe(d, c, buf) }()
				pipe(c, d, make([]byte, 4096))
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { ln.Close() }
}

func pipe(dst, src net.Conn, buf []byte) {
	for {
		n, err := src.Read(buf)
		if n > 0 {
			dst.Write(buf[:n])
		}
		if err != nil {
			return
		}
	}
}

func TestPortCheck(t *testing.T) {
	saved := probeAddrs
	t.Cleanup(func() { probeAddrs = saved })
	own := false
	probeAddrs = func(context.Context, []string) []probeAddr { return []probeAddr{{"127.0.0.1", own}} }

	s, _, _ := outsideTest(t)
	inner := s.outside.addr.String()
	s.outside.addr = &net.TCPAddr{Port: 1} // ce port n'est pas ouvert sur la machine
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: s.routes(), TLSConfig: &tls.Config{GetCertificate: s.certFor}}
	go srv.ServeTLS(ln, "", "")
	t.Cleanup(func() { srv.Close() })
	mainPort := ln.Addr().(*net.TCPAddr).Port
	s.cfg.Listen = ":" + strconv.Itoa(mainPort)

	now := time.Now()
	check := func(port int, want string) {
		t.Helper()
		s.store.Update(func(d *DB) error { d.Outside = &OutsideSettings{"agents.exemple.fr", port}; return nil })
		s.checkPort(context.Background(), now)
		if v := s.outsideViewOf(s.store.View()); v.Status != want {
			t.Errorf("%s au lieu de %s", v.Status, want)
		}
	}
	alerts := func() (n int) {
		for _, e := range s.store.View().Events {
			if e.Level == "error" && strings.Contains(e.Message, "toujours fermé") {
				n++
			}
		}
		return n
	}

	port, stop := forward(t, inner)
	check(port, portOpen)
	own = true
	check(port, portDirect)
	own = false
	stop()
	check(port, portClosed)
	if v := s.outsideViewOf(s.store.View()); v.HostPort != port {
		t.Error("port conseillé", v.HostPort)
	}
	check(mainPort, portClosed) // l'interface répond à cette adresse, pas le port des agents

	// Une alerte, une seule, et seulement après un moment.
	check(port, portClosed)
	now = now.Add(portAlertAfter - time.Second)
	check(port, portClosed)
	if alerts() != 0 {
		t.Error("alerte trop tôt")
	}
	now = now.Add(time.Second)
	check(port, portClosed)
	now = now.Add(time.Hour)
	check(port, portClosed)
	if alerts() != 1 {
		t.Error("alertes :", alerts())
	}

	// Sans réponse du port principal, rien ne prouve que l'adresse est celle de la machine.
	s.cfg.Listen = ":1"
	check(port, portUnknown)

	// Une machine arrivée par ce port prouve qu'il est ouvert.
	s.port.heard = true
	check(port, portOpen)
}

func TestHostPort(t *testing.T) {
	for in, want := range map[int]int{8444: 8444, 8445: 8445, 443: 8444, 8443: 8444} {
		if got := (&OutsideSettings{Port: in}).hostPort(); got != want {
			t.Errorf("%d : %d", in, got)
		}
	}
}
