package server

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"time"
)

// Une preuve écrite par l'API met de quelques secondes à plusieurs minutes à atteindre les serveurs DNS du domaine.
// Demander la validation trop tôt la ferait refuser, et les autorités limitent le nombre de refus.
const (
	dnsMaxWait   = 5 * time.Minute  // ensuite on tente quand même : un DNS interne peut cacher la réponse publique
	dnsBlindWait = 2 * time.Minute  // quand un pare-feu empêche d'interroger ces serveurs
	dnsPause     = 10 * time.Second // entre deux essais
)

// waitDNS attend que tous les serveurs du domaine donnent les valeurs publiées.
func waitDNS(ctx context.Context, want map[string][]string, visible func(ctx context.Context, fqdn string, values []string) (ok, answered bool), max, blind, pause time.Duration) error {
	start, heard := time.Now(), false
	for {
		all := true
		for fqdn, values := range want {
			ok, answered := visible(ctx, fqdn, values)
			all, heard = all && ok, heard || answered
		}
		if d := time.Since(start); all || d >= max || !heard && d >= blind {
			return ctx.Err()
		}
		select {
		case <-time.After(pause):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// dnsVisible interroge directement les serveurs du domaine : un résolveur garderait l'ancienne réponse en mémoire.
func dnsVisible(ctx context.Context, fqdn string, values []string) (ok, answered bool) {
	ok = true
	for _, addr := range nameServers(ctx, fqdn) {
		got, err := lookupTXT(ctx, addr, fqdn)
		var e *net.DNSError
		if err != nil && !(errors.As(err, &e) && e.IsNotFound) {
			continue // serveur injoignable : les autres suffisent
		}
		answered = true
		for _, v := range values {
			ok = ok && slices.Contains(got, v)
		}
	}
	return ok && answered, answered
}

func lookupTXT(ctx context.Context, server, name string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, server)
	}}
	return r.LookupTXT(ctx, name+".")
}

// nameServers remonte jusqu'à la zone qui contient ce nom et renvoie l'adresse de chacun de ses serveurs.
func nameServers(ctx context.Context, name string) []string {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	for strings.Contains(name, ".") {
		if list, err := net.DefaultResolver.LookupNS(ctx, name+"."); err == nil && len(list) > 0 {
			var out []string
			for _, ns := range list {
				ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", ns.Host)
				if err != nil || len(ips) == 0 {
					continue
				}
				ip := ips[0]
				for _, x := range ips { // beaucoup de réseaux n'ont pas d'IPv6
					if x.Unmap().Is4() {
						ip = x.Unmap()
						break
					}
				}
				out = append(out, net.JoinHostPort(ip.String(), "53"))
			}
			return out
		}
		_, name, _ = strings.Cut(name, ".")
	}
	return nil
}
