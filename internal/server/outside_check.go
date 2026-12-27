package server

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Écouter sur le port 8444 ne suffit pas : dans Docker, il reste fermé sur la machine tant que compose.yaml ne l'ouvre pas.
// Le serveur s'appelle donc lui-même par l'adresse de la machine. Il ne dit « fermé » que s'il en est sûr : le port
// principal répond à la même adresse, et celui des agents y est refusé. Un pare-feu qui ne répond pas laisse un doute.

const (
	portOpen    = "open"
	portDirect  = "direct" // Certmanager utilise le réseau de la machine : rien à ouvrir dans compose.yaml
	portClosed  = "closed"
	portUnknown = "unknown"

	portCheckEvery = time.Minute
	portAlertAfter = 15 * time.Minute // le temps de modifier compose.yaml
	portTimeout    = 2 * time.Second
)

// portCheck est ce que l'on sait du port des machines extérieures, vu de la machine.
type portCheck struct {
	mu      sync.Mutex
	of      OutsideSettings // réglage contrôlé
	status  string
	host    int  // port de la machine qui mène à celui des agents, 0 s'il n'est pas connu
	heard   bool // une autre machine est déjà arrivée par ce port
	since   time.Time
	alerted bool
	probes  map[string]string // nom demandé par un essai en cours -> port où il est arrivé
}

type probeAddr struct {
	ip  string
	own bool // adresse portée par ce serveur lui-même, sans Docker entre les deux
}

// probeAddrs garde les adresses privées de la machine : une adresse publique mènerait à la box, qui ne dit rien de Docker.
var probeAddrs = func(ctx context.Context, names []string) []probeAddr {
	own := map[string]bool{}
	if list, err := net.InterfaceAddrs(); err == nil {
		for _, a := range list {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				own[p.Addr().String()] = true
			}
		}
	}
	var out []probeAddr
	for _, n := range names {
		ips, err := lookupHost(ctx, n)
		if err != nil {
			continue
		}
		for _, v := range ips {
			a, err := netip.ParseAddr(v)
			if err != nil || a.Unmap().IsLoopback() {
				continue
			}
			p := probeAddr{a.Unmap().String(), own[a.Unmap().String()]}
			if (p.own || a.Unmap().IsPrivate()) && !slices.Contains(out, p) && len(out) < 4 {
				out = append(out, p)
			}
		}
	}
	return out
}

// arrived note par quel port arrive une connexion. Un essai se reconnaît au nom qu'il demande.
func (p *portCheck) arrived(h *tls.ClientHelloInfo, port string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.probes[h.ServerName]; ok {
		p.probes[h.ServerName] = port
		return
	}
	if port != "agents" || p.heard || h.Conn == nil {
		return
	}
	if a, err := netip.ParseAddrPort(h.Conn.RemoteAddr().String()); err == nil && !a.Addr().Unmap().IsLoopback() {
		p.heard = true
	}
}

// reach dit quel port de ce serveur répond à cette adresse : « main », « agents », « no » si aucun, ou "" dans le doute.
func (p *portCheck) reach(ctx context.Context, ip string, port int) string {
	name := newID() + ".invalid"
	p.mu.Lock()
	if p.probes == nil {
		p.probes = map[string]string{}
	}
	p.probes[name] = "no"
	p.mu.Unlock()
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: portTimeout}, Config: &tls.Config{ServerName: name,
		InsecureSkipVerify: true}} // rien n'est envoyé ni lu : seul compte le port d'arrivée, noté par arrived
	ctx, cancel := context.WithTimeout(ctx, 2*portTimeout)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err == nil {
		c.Close()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	got := p.probes[name]
	delete(p.probes, name)
	if got == "no" && err != nil && !errors.Is(err, syscall.ECONNREFUSED) {
		return ""
	}
	return got
}

// hostPort est le port à ouvrir sur la machine : le même que sur la box, sauf s'il sert déjà à l'interface.
func (o *OutsideSettings) hostPort() int {
	if slices.Contains([]int{80, 443, 8443}, o.Port) {
		return outsidePortNumber
	}
	return o.Port
}

func (s *Server) lookPort(ctx context.Context, o OutsideSettings) (status string, host int) {
	s.outside.mu.Lock()
	addr, _ := s.outside.addr.(*net.TCPAddr)
	s.outside.mu.Unlock()
	u, err := url.Parse(s.publicURL())
	if addr == nil || err != nil {
		return portUnknown, 0
	}
	main, _ := strconv.Atoi(u.Port())
	if main == 0 {
		main = 443
	}
	ports := []int{o.hostPort()}
	for _, p := range []int{o.Port, addr.Port} {
		if !slices.Contains(ports, p) {
			ports = append(ports, p)
		}
	}
	status = portUnknown
	for _, a := range probeAddrs(ctx, s.cfg.Hostnames) {
		if s.port.reach(ctx, a.ip, main) != "main" {
			continue
		}
		sure := true
		for _, p := range ports {
			switch s.port.reach(ctx, a.ip, p) {
			case "agents":
				if a.own {
					return portDirect, p
				}
				return portOpen, p
			case "":
				sure = false
			}
		}
		if sure {
			status = portClosed
		}
	}
	return status, 0
}

// checkPort contrôle le port, et alerte une fois s'il reste fermé.
func (s *Server) checkPort(ctx context.Context, now time.Time) {
	o := s.store.View().Outside
	if o == nil || !s.outsideOpen() {
		return
	}
	status, host := s.lookPort(ctx, *o)
	if cur := s.store.View().Outside; ctx.Err() != nil || cur == nil || *cur != *o {
		return // réglage changé pendant l'essai
	}
	p := &s.port
	p.mu.Lock()
	if p.of != *o {
		p.of, p.since, p.alerted = *o, time.Time{}, false
	}
	if p.heard && host == 0 {
		status = portOpen
	}
	p.status, p.host = status, host
	alert := false
	if status != portClosed {
		p.since, p.alerted = time.Time{}, p.alerted && status == portUnknown
	} else if p.since.IsZero() {
		p.since = now
	} else if !p.alerted && now.Sub(p.since) >= portAlertAfter {
		p.alerted, alert = true, true
	}
	p.mu.Unlock()
	if alert {
		s.event("error", "Le port des agents est toujours fermé sur la machine de Certmanager. Dans compose.yaml, sous « ports », il manque la ligne %s", portLine(o))
	}
}

func portLine(o *OutsideSettings) string {
	return `- "` + strconv.Itoa(o.hostPort()) + ":" + strings.TrimPrefix(outsideAddr, ":") + `"`
}

func (s *Server) watchPort(ctx context.Context) {
	wait := 2 * time.Second // le temps que les ports s'ouvrent
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		s.checkPort(ctx, time.Now())
		wait = portCheckEvery
	}
}

// portView donne l'état du port et celui de la machine à indiquer sur la box.
func (s *Server) portView(o *OutsideSettings) (status string, host int) {
	s.port.mu.Lock()
	defer s.port.mu.Unlock()
	status, host = portUnknown, o.hostPort()
	if s.port.of == *o && s.port.status != "" {
		status = s.port.status
		if s.port.host != 0 {
			host = s.port.host
		}
	}
	return status, host
}
