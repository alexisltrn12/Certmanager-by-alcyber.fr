package server

import (
	"context"
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// Variable pour que les tests puissent viser un faux service.
var gandiAPI = "https://api.gandi.net/v5"

// gandiDNS utilise un jeton d'accès personnel (LiveDNS).
type gandiDNS struct{ token string }

// Gandi remplace toutes les valeurs d'un nom à la fois : deux demandes en même temps s'effaceraient l'une l'autre.
var gandiMu sync.Mutex

func (g gandiDNS) call(ctx context.Context, method, path string, in, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	return apiCall(ctx, "Gandi", method, gandiAPI+path, map[string]string{"Authorization": "Bearer " + g.token}, body, out)
}

func (g gandiDNS) list(ctx context.Context, org string) ([]string, error) {
	const size = 100
	var out []string
	for page := 1; page <= 50; page++ {
		q := url.Values{"page": {strconv.Itoa(page)}, "per_page": {strconv.Itoa(size)}}
		if org != "" {
			q.Set("sharing_id", org)
		}
		var z []struct {
			FQDN string `json:"fqdn"`
		}
		if err := g.call(ctx, "GET", "/livedns/domains?"+q.Encode(), nil, &z); err != nil {
			return nil, err
		}
		for _, x := range z {
			out = append(out, x.FQDN)
		}
		if len(z) < size {
			break
		}
	}
	return out, nil
}

// zones peut rester vide : Gandi ne liste par défaut que les domaines de l'organisation personnelle, et un jeton
// n'a pas toujours le droit de voir les autres organisations.
func (g gandiDNS) zones(ctx context.Context) ([]string, error) {
	out, err := g.list(ctx, "")
	if err != nil {
		return nil, err
	}
	var orgs []struct {
		ID string `json:"id"`
	}
	if g.call(ctx, "GET", "/organization/organizations", nil, &orgs) == nil {
		for _, o := range orgs {
			more, _ := g.list(ctx, o.ID)
			out = append(out, more...)
		}
	}
	return sorted(out), nil
}

// zoneFor interroge chaque domaine possible, sans se fier à la liste.
func (g gandiDNS) zoneFor(ctx context.Context, fqdn string) (string, error) {
	labels := strings.Split(strings.TrimPrefix(fqdn, "_acme-challenge."), ".")
	var refused error
	for i := 0; i < len(labels)-1; i++ {
		cand := strings.Join(labels[i:], ".")
		err := g.call(ctx, "GET", "/livedns/domains/"+url.PathEscape(cand), nil, nil)
		switch apiStatus(err) {
		case 404:
		case 403: // Gandi répond aussi 403 pour un domaine absent
			refused = err
		default:
			return cand, err
		}
	}
	if refused != nil {
		return "", refused
	}
	return "", errNoZone(fqdn, "Gandi")
}

type gandiSet struct {
	TTL    int      `json:"rrset_ttl,omitempty"`
	Values []string `json:"rrset_values"`
}

// change ajoute ou retire une valeur, sans toucher aux autres.
func (g gandiDNS) change(ctx context.Context, path, value string, add bool) error {
	gandiMu.Lock()
	defer gandiMu.Unlock()
	set := gandiSet{TTL: 300}
	if err := g.call(ctx, "GET", path, nil, &set); err != nil && apiStatus(err) != 404 {
		return err
	}
	n := len(set.Values)
	// Gandi renvoie les valeurs entre guillemets.
	set.Values = slices.DeleteFunc(set.Values, func(v string) bool { return strings.Trim(v, `"`) == value })
	if add {
		set.Values = append(set.Values, value)
	} else if len(set.Values) == n {
		return nil
	} else if len(set.Values) == 0 {
		return g.call(ctx, "DELETE", path, nil, nil)
	}
	return g.call(ctx, "PUT", path, set, nil)
}

func (g gandiDNS) Present(ctx context.Context, fqdn, value string) (func(context.Context) error, error) {
	zone, err := g.zoneFor(ctx, fqdn)
	if err != nil {
		return nil, err
	}
	path := "/livedns/domains/" + url.PathEscape(zone) + "/records/" + url.PathEscape(fqdn[:len(fqdn)-len(zone)-1]) + "/TXT"
	if err := g.change(ctx, path, value, true); err != nil {
		return nil, err
	}
	return func(ctx context.Context) error { return g.change(ctx, path, value, false) }, nil
}
