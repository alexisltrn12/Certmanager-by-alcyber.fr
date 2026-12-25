package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Variable pour que les tests puissent viser un faux service.
var cloudflareAPI = "https://api.cloudflare.com/client/v4"

// cloudflareDNS utilise un jeton API limité au droit « DNS : Modifier ».
type cloudflareDNS struct{ token string }

type cfZone struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (c cloudflareDNS) call(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, cloudflareAPI+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	cli := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirection refusée") }}
	resp, err := cli.Do(req)
	if err != nil {
		return fmt.Errorf("Cloudflare injoignable : %w", err)
	}
	defer resp.Body.Close()
	var r struct {
		Success bool `json:"success"`
		Errors  []struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
		Result json.RawMessage `json:"result"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&r); err != nil {
		return fmt.Errorf("réponse inattendue de Cloudflare (%s)", resp.Status)
	}
	if !r.Success || resp.StatusCode >= 300 {
		var msgs []string
		for _, e := range r.Errors {
			msgs = append(msgs, fmt.Sprintf("%s (%d)", e.Message, e.Code))
		}
		hint := ""
		if resp.StatusCode == 400 || resp.StatusCode == 401 || resp.StatusCode == 403 {
			hint = ". Vérifiez le jeton et son droit « DNS : Modifier » (DNS Edit)"
		}
		return fmt.Errorf("Cloudflare a refusé la demande : %s%s", strings.Join(msgs, ", "), hint)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(r.Result, out)
}

// zones sert à contrôler le jeton dès sa saisie.
func (c cloudflareDNS) zones(ctx context.Context) ([]string, error) {
	var z []cfZone
	if err := c.call(ctx, "GET", "/zones?per_page=50", nil, &z); err != nil {
		return nil, err
	}
	if len(z) == 0 {
		return nil, errors.New("ce jeton ne donne accès à aucun domaine : donnez-lui le droit « DNS : Modifier » sur vos domaines")
	}
	var out []string
	for _, x := range z {
		out = append(out, x.Name)
	}
	slices.Sort(out)
	return out, nil
}

// zoneFor cherche la zone la plus précise : a.b.exemple.fr, b.exemple.fr, exemple.fr…
func (c cloudflareDNS) zoneFor(ctx context.Context, name string) (cfZone, error) {
	labels := strings.Split(strings.TrimPrefix(name, "_acme-challenge."), ".")
	for i := 0; i < len(labels)-1; i++ {
		cand := strings.Join(labels[i:], ".")
		var z []cfZone
		if err := c.call(ctx, "GET", "/zones?name="+url.QueryEscape(cand), nil, &z); err != nil {
			return cfZone{}, err
		}
		if len(z) > 0 {
			return z[0], nil
		}
	}
	return cfZone{}, fmt.Errorf("le domaine %s n'est pas dans les zones accessibles avec ce jeton Cloudflare", strings.Join(labels, "."))
}

func (c cloudflareDNS) Present(ctx context.Context, fqdn, value string) (func(context.Context) error, error) {
	z, err := c.zoneFor(ctx, fqdn)
	if err != nil {
		return nil, err
	}
	base := "/zones/" + url.PathEscape(z.ID) + "/dns_records"
	var rec struct {
		ID string `json:"id"`
	}
	if err := c.call(ctx, "POST", base, map[string]any{"type": "TXT", "name": fqdn, "content": `"` + value + `"`, "ttl": 60}, &rec); err != nil {
		return nil, err
	}
	return func(ctx context.Context) error {
		return c.call(ctx, "DELETE", base+"/"+url.PathEscape(rec.ID), nil, nil)
	}, nil
}
