package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
)

// dnsProvider publie la preuve de propriété d'un domaine et renvoie de quoi l'effacer.
type dnsProvider interface {
	Present(ctx context.Context, fqdn, value string) (cleanup func(context.Context) error, err error)
}

// hookDNS délègue à un script déclaré dans server.json.
type hookDNS struct{ argv []string }

func (h hookDNS) Present(ctx context.Context, fqdn, value string) (func(context.Context) error, error) {
	if _, err := runCommand(ctx, h.argv, []string{"present", fqdn, value}, ""); err != nil {
		return nil, err
	}
	return func(ctx context.Context) error {
		_, err := runCommand(ctx, h.argv, []string{"cleanup", fqdn, value}, "")
		return err
	}, nil
}

// dnsAccount est un compte chez un fournisseur DNS, relié depuis l'interface.
type dnsAccount interface {
	dnsProvider
	// zones liste les domaines ouverts par la clé. Sert à la contrôler dès sa saisie.
	zones(ctx context.Context) ([]string, error)
}

// dnsNames : les fournisseurs proposés dans l'interface. Le code est enregistré dans la base et ne doit plus changer.
var dnsNames = map[string]string{"cloudflare": "Cloudflare", "ovh": "OVHcloud", "gandi": "Gandi", "ionos": "IONOS"}

// dnsKeys reçoit les clés saisies. OVHcloud en demande trois, les autres une seule.
type dnsKeys struct{ Token, AppKey, AppSecret, ConsumerKey string }

// secret réunit les clés en un seul texte, celui qui sera chiffré. Une clé ne contient jamais d'espace.
func (k dnsKeys) secret(provider string) (string, error) {
	list := []string{k.Token}
	if provider == "ovh" {
		list = []string{k.AppKey, k.AppSecret, k.ConsumerKey}
	}
	for i, x := range list {
		x = strings.TrimSpace(x)
		if len(x) < 10 || len(x) > 500 || strings.ContainsFunc(x, func(r rune) bool { return r <= ' ' || r > '~' }) {
			return "", bad("cette clé semble incomplète : copiez-la en entier")
		}
		list[i] = x
	}
	if provider == "ionos" && !strings.Contains(list[0], ".") {
		return "", bad("la clé IONOS a deux parties, à coller ensemble avec un point entre les deux : préfixe.secret")
	}
	return strings.Join(list, " "), nil
}

func openDNS(provider, secret string) (dnsAccount, error) {
	switch provider {
	case "cloudflare":
		return cloudflareDNS{secret}, nil
	case "gandi":
		return gandiDNS{secret}, nil
	case "ionos":
		return ionosDNS{secret}, nil
	case "ovh":
		if k := strings.Fields(secret); len(k) == 3 {
			return ovhDNS{k[0], k[1], k[2]}, nil
		}
	}
	return nil, bad("choisissez le fournisseur de votre DNS")
}

// apiError est un refus du fournisseur, avec son code HTTP.
type apiError struct {
	name, msg string
	status    int
}

func (e *apiError) Error() string {
	if e.status == 401 || e.status == 403 {
		return fmt.Sprintf("%s a refusé la clé ou ses droits : %s", e.name, e.msg)
	}
	return fmt.Sprintf("%s a répondu par une erreur : %s", e.name, e.msg)
}

func apiStatus(err error) int {
	var e *apiError
	if errors.As(err, &e) {
		return e.status
	}
	return 0
}

// apiCall appelle l'API d'un fournisseur en JSON. body est déjà encodé, car OVHcloud le signe ; il est nil s'il n'y en a pas.
func apiCall(ctx context.Context, name, method, url string, head map[string]string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range head {
		req.Header.Set(k, v)
	}
	// Suivre une redirection enverrait la clé ailleurs.
	cli := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirection refusée") }}
	resp, err := cli.Do(req)
	if err != nil {
		return fmt.Errorf("%s injoignable : %w", name, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("%s injoignable : %w", name, err)
	}
	if resp.StatusCode >= 300 {
		return &apiError{name, apiMessage(b, resp.Status), resp.StatusCode}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("réponse inattendue de %s (%s)", name, resp.Status)
	}
	return nil
}

// apiMessage relève l'explication du fournisseur : un objet chez OVHcloud et Gandi, une liste d'objets chez IONOS.
func apiMessage(b []byte, status string) string {
	type item struct{ Code, Message any }
	var list []item
	if json.Unmarshal(b, &list) != nil {
		list = make([]item, 1)
		json.Unmarshal(b, &list[0])
	}
	var out []string
	for _, x := range list {
		if m, _ := x.Message.(string); m != "" {
			out = append(out, m)
		} else if c, _ := x.Code.(string); c != "" {
			out = append(out, c)
		}
	}
	msg := []rune(strings.Join(out, ", "))
	if len(msg) == 0 {
		return status
	}
	return fmt.Sprintf("%s (%s)", string(msg[:min(len(msg), 300)]), status)
}

// zoneOf choisit la zone la plus précise qui contient ce nom : b.exemple.fr avant exemple.fr.
func zoneOf(zones []string, fqdn string) string {
	best := ""
	for _, z := range zones {
		if strings.HasSuffix(strings.ToLower(fqdn), "."+strings.ToLower(z)) && len(z) > len(best) {
			best = z
		}
	}
	return best
}

func errNoZone(fqdn, name string) error {
	return fmt.Errorf("le domaine %s n'est pas parmi ceux ouverts par cette clé %s", strings.TrimPrefix(fqdn, "_acme-challenge."), name)
}

func errNoZones(name string) error {
	return fmt.Errorf("cette clé %s ne donne accès à aucun domaine", name)
}

func sorted(list []string) []string {
	slices.Sort(list)
	return slices.Compact(list)
}
