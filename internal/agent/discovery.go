package agent

import (
	"context"
	"crypto/x509"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"certmanager/internal/discover"
	"certmanager/internal/pki"
	"certmanager/internal/proto"
)

const (
	discoverEvery   = 12 * time.Hour
	discoverTimeout = 3 * time.Minute
	maxScanFiles    = 5000
	maxScanSize     = 1 << 20
	maxBundle       = 20 // au-delà, c'est une liste d'autorités et non un certificat de service
	maxNames        = 40
	maxReport       = 1_500_000
)

type listener struct{ addr, label, process string }

// Ces services ne commencent pas par TLS : inutile de remplir leur journal d'erreurs.
var plainPorts = []string{"21", "22", "23", "25", "53", "88", "110", "111", "135", "139", "143", "389", "445", "464", "587", "593",
	"1433", "3268", "3306", "5432", "6379", "11211"}

type findings struct {
	mu    sync.Mutex
	order []string
	certs map[string]*proto.FoundCert
	names []string
}

func (f *findings) add(raw []byte, p proto.Place) {
	c, err := x509.ParseCertificate(raw)
	if err != nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	id := pki.SHA256(c)
	x := f.certs[id]
	if x == nil {
		x = &proto.FoundCert{DER: raw}
		f.certs[id] = x
		f.order = append(f.order, id)
		for _, n := range c.DNSNames {
			if !strings.Contains(n, "*") && len(f.names) < maxNames && !slices.Contains(f.names, n) {
				f.names = append(f.names, n)
			}
		}
	}
	if len(x.Places) < proto.MaxPlaces && !slices.Contains(x.Places, p) {
		x.Places = append(x.Places, p)
	}
}

// discovery analyse la machine quand le serveur le demande, au démarrage, puis deux fois par jour.
func (c *Config) discovery(ctx context.Context, cli *http.Client, request int) error {
	if request == 0 || request == c.scanRequest && time.Now().Before(c.nextScan) { // 0 : serveur antérieur à la 1.2.0
		return nil
	}
	sctx, cancel := context.WithTimeout(ctx, discoverTimeout)
	defer cancel()
	d := c.scan(sctx)
	d.Request = request
	c.scanRequest, c.nextScan = request, time.Now().Add(discoverEvery)
	err := call(ctx, cli, c, "POST", "/agent/v1/discovery", d, nil)
	if err != nil {
		c.nextScan = time.Now().Add(10 * time.Minute)
	}
	return err
}

func (c *Config) scan(ctx context.Context) proto.Discovery {
	f := &findings{certs: map[string]*proto.FoundCert{}}
	var out proto.Discovery
	if scanFiles(ctx, f, slices.Concat(c.AllowedPaths, discoverPaths(), c.DiscoveryPaths)) {
		out.Notes = append(out.Notes, "Trop de fichiers à lire : l'analyse des dossiers est incomplète.")
	}
	ls, err := localServices(ctx, f)
	if err != nil {
		out.Notes = append(out.Notes, err.Error())
	}
	f.probe(ctx, ls)
	out.Sites, out.SiteNotes = c.webSites(ctx)
	out.Certbot = certbotUse(ctx, out.Sites)
	if ctx.Err() != nil {
		out.Notes = append(out.Notes, "Analyse interrompue car trop longue : la liste est incomplète.")
	}
	size := 0
	for _, id := range f.order {
		x := f.certs[id]
		size += len(x.DER)*4/3 + 50
		for _, p := range x.Places {
			size += len(p.Where) + len(p.Detail) + 50
		}
		if size > maxReport || len(out.Certs) == proto.MaxFound {
			out.Notes = append(out.Notes, "Trop de certificats : la liste est incomplète.")
			break
		}
		out.Certs = append(out.Certs, *x)
	}
	return out
}

// scanFiles ne retient que les certificats de service : ni autorités, ni clés privées.
func scanFiles(ctx context.Context, f *findings, roots []string) (truncated bool) {
	seen := map[string]bool{}
	for _, root := range roots {
		real, err := filepath.EvalSymlinks(root)
		if err != nil {
			continue
		}
		filepath.WalkDir(real, func(path string, e fs.DirEntry, err error) error {
			if ctx.Err() != nil {
				return fs.SkipAll
			}
			if err != nil {
				return nil
			}
			ext := strings.ToLower(filepath.Ext(path))
			if e.IsDir() || seen[path] || !slices.Contains([]string{".pem", ".crt", ".cer", ".cert"}, ext) {
				return nil
			}
			if len(seen) >= maxScanFiles {
				truncated = true
				return fs.SkipAll
			}
			seen[path] = true
			st, err := os.Stat(path)
			if err != nil || !st.Mode().IsRegular() || st.Size() > maxScanSize {
				return nil
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return nil
			}
			certs, err := pki.ParseCerts(b)
			if err != nil || len(certs) > maxBundle {
				return nil
			}
			for _, x := range certs {
				if x.IsCA || x.Version < 3 && string(x.RawIssuer) == string(x.RawSubject) {
					continue
				}
				f.add(x.Raw, proto.Place{Kind: "file", Where: path})
			}
			return nil
		})
	}
	return
}

// probe interroge les ports ouverts de la machine, d'abord sans nom puis avec les noms
// déjà trouvés : un même port peut servir plusieurs sites.
func (f *findings) probe(ctx context.Context, ls []listener) {
	names := slices.Clone(f.names)
	slots := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, l := range ls {
		if _, port, _ := net.SplitHostPort(l.addr); slices.Contains(plainPorts, port) {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			place := proto.Place{Kind: "port", Where: l.label, Detail: l.process}
			raw, err := discover.Leaf(ctx, l.addr, "")
			if err == nil {
				f.add(raw, place)
			} else if !errors.Is(err, discover.ErrNoCert) {
				return
			}
			for _, n := range names {
				if ctx.Err() != nil {
					return
				}
				if raw, err := discover.Leaf(ctx, l.addr, n); err == nil {
					f.add(raw, place)
				}
			}
		}()
	}
	wg.Wait()
}

// newListener donne l'adresse à interroger et celle à afficher.
func newListener(ip net.IP, port, process string) listener {
	l := listener{process: process, label: net.JoinHostPort(ip.String(), port)}
	switch {
	case !ip.IsUnspecified():
		l.addr = l.label
	case ip.To4() != nil:
		l.addr, l.label = "127.0.0.1:"+port, "port "+port
	default:
		// « localhost » essaie IPv6 puis IPv4 : un port ouvert sur [::] répond en général aux deux.
		l.addr, l.label = "localhost:"+port, "port "+port
	}
	return l
}

func uniqueListeners(ls []listener) []listener {
	seen := map[string]bool{}
	return slices.DeleteFunc(ls, func(l listener) bool {
		dup := seen[l.label]
		seen[l.label] = true
		return dup
	})
}
