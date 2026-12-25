package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type Config struct {
	Listen       string         `json:"listen"`
	WebListen    string         `json:"web_listen"` // second port pour les navigateurs, par exemple ":443"
	Hostnames    []string       `json:"hostnames"`
	PublicURL    string         `json:"public_url"`
	DataDir      string         `json:"data_dir"`
	TLSCert      string         `json:"tls_cert"`
	TLSKey       string         `json:"tls_key"`
	HTTP01Listen string         `json:"http01_listen"`
	Issuers      []IssuerConfig `json:"issuers"`
	Alerts       AlertConfig    `json:"alerts"`

	// Demander à GitHub, toutes les 5 minutes, si une version plus récente est publiée. Vrai par défaut.
	CheckUpdates bool `json:"check_updates"`

	// Adresses des proxys (Nginx…) placés devant le serveur : eux seuls peuvent annoncer l'adresse du visiteur.
	TrustedProxies []string `json:"trusted_proxies"`
	proxies        []netip.Prefix

	// Essai de restauration : l'interface se consulte, mais rien ne part et rien n'est renouvelé. Voir restore_docker.go.
	Trial bool `json:"-"`

	path string // emplacement de ce fichier, pour le sauvegarder
}

// IssuerConfig décrit une source de certificats. L'interface web ne crée que des sources ACME (voir ManagedIssuer) :
// une commande ne se règle que dans ce fichier, donc personne ne peut en faire exécuter une depuis l'interface.
type IssuerConfig struct {
	Name string `json:"name"`
	Type string `json:"type"` // acme | command | local_ca

	// acme
	Directory string   `json:"directory"`
	Email     string   `json:"email"`
	Challenge string   `json:"challenge"` // http-01 | dns-01
	DNSHook   []string `json:"dns_hook"`
	DNSWait   int      `json:"dns_wait_seconds"`
	EABKid    string   `json:"eab_kid"`
	EABHmac   string   `json:"eab_hmac"`
	CAFile    string   `json:"ca_file"`

	// command
	Command []string `json:"command"`

	// local_ca
	CACert string `json:"ca_cert"`
	CAKey  string `json:"ca_key"`
	Days   int    `json:"days"`
}

type AlertConfig struct {
	Days       []int  `json:"days"`
	WebhookURL string `json:"webhook_url"`
	SMTPHost   string `json:"smtp_host"`
	SMTPPort   int    `json:"smtp_port"`
	SMTPUser   string `json:"smtp_user"`
	SMTPPass   string `json:"smtp_password"` // ou variable CERTMANAGER_SMTP_PASSWORD
	MailFrom   string `json:"mail_from"`
	MailTo     string `json:"mail_to"`
}

func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := &Config{Listen: ":8443", CheckUpdates: true}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(c); err != nil {
		return nil, fmt.Errorf("%s : %w", path, err)
	}
	base, err := filepath.Abs(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	abs := func(p *string) {
		if *p != "" && !filepath.IsAbs(*p) {
			*p = filepath.Join(base, *p)
		}
	}
	if c.DataDir == "" {
		c.DataDir = "data"
	}
	c.path = filepath.Join(base, filepath.Base(path))
	abs(&c.DataDir)
	abs(&c.TLSCert)
	abs(&c.TLSKey)
	list := func(env string, dest *[]string) {
		if v := strings.FieldsFunc(os.Getenv(env), func(r rune) bool { return r == ',' || r == ' ' }); len(v) > 0 {
			*dest = v
		}
	}
	// Pour Docker : les réglages courants se font sans écrire de server.json.
	list("CERTMANAGER_HOSTNAMES", &c.Hostnames)
	list("CERTMANAGER_TRUSTED_PROXIES", &c.TrustedProxies)
	if v := os.Getenv("CERTMANAGER_PUBLIC_URL"); v != "" {
		c.PublicURL = v
	}
	if v := os.Getenv("CERTMANAGER_CHECK_UPDATES"); v != "" {
		if c.CheckUpdates, err = strconv.ParseBool(v); err != nil {
			return nil, errors.New("configuration : CERTMANAGER_CHECK_UPDATES doit valoir true ou false")
		}
	}
	if v := os.Getenv(trialEnv); v != "" {
		if c.Trial, err = strconv.ParseBool(v); err != nil {
			return nil, errors.New("configuration : " + trialEnv + " doit valoir true ou false")
		}
		c.CheckUpdates = c.CheckUpdates && !c.Trial
	}
	if len(c.Hostnames) == 0 {
		return nil, errors.New("configuration : « hostnames » (ou la variable CERTMANAGER_HOSTNAMES) doit contenir le nom ou l'adresse IP du serveur")
	}
	for _, p := range c.TrustedProxies {
		x, err := netip.ParsePrefix(p)
		if a, e := netip.ParseAddr(p); e == nil {
			x, err = a.Unmap().WithZone("").Prefix(a.Unmap().BitLen())
		}
		if err != nil || x.Bits() == 0 {
			return nil, fmt.Errorf("configuration : « trusted_proxies » : %q n'est pas une adresse IP ni une plage", p)
		}
		c.proxies = append(c.proxies, x)
	}
	if len(c.Alerts.Days) == 0 {
		c.Alerts.Days = []int{30, 14, 7, 3, 1}
	}
	if p := os.Getenv("CERTMANAGER_SMTP_PASSWORD"); p != "" {
		c.Alerts.SMTPPass = p
	}
	seen := map[string]bool{}
	for i := range c.Issuers {
		is := &c.Issuers[i]
		if is.Name == "" || seen[is.Name] {
			return nil, fmt.Errorf("configuration : la source n° %d doit avoir un nom unique", i+1)
		}
		seen[is.Name] = true
		bad := ""
		switch is.Type {
		case "acme":
			if is.Challenge == "" {
				is.Challenge = "http-01"
			}
			if is.Directory == "" {
				bad = "« directory » manquant"
			} else if is.Challenge == "http-01" && c.HTTP01Listen == "" {
				bad = "« http01_listen » (par exemple \":80\") est nécessaire pour http-01"
			} else if is.Challenge == "dns-01" && len(is.DNSHook) == 0 {
				bad = "« dns_hook » est nécessaire pour dns-01"
			} else if is.Challenge != "http-01" && is.Challenge != "dns-01" {
				bad = "« challenge » doit valoir http-01 ou dns-01"
			}
			abs(&is.CAFile)
		case "command":
			if len(is.Command) == 0 {
				bad = "« command » manquant"
			}
		case "local_ca":
			if is.CACert == "" {
				is.CACert = filepath.Join(c.DataDir, "ca-"+fmt.Sprint(i+1)+".crt")
			}
			if is.CAKey == "" {
				is.CAKey = filepath.Join(c.DataDir, "ca-"+fmt.Sprint(i+1)+".key")
			}
			abs(&is.CACert)
			abs(&is.CAKey)
			if is.Days <= 0 {
				is.Days = 90
			}
		default:
			bad = fmt.Sprintf("type %q inconnu (acme, command ou local_ca)", is.Type)
		}
		if bad != "" {
			return nil, fmt.Errorf("configuration : source %q : %s", is.Name, bad)
		}
	}
	return c, nil
}
