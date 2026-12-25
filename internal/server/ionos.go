package server

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
)

// Variable pour que les tests puissent viser un faux service.
var ionosAPI = "https://api.hosting.ionos.com/dns/v1"

// ionosDNS utilise une clé API au format préfixe.secret.
type ionosDNS struct{ key string }

type ionosZone struct{ ID, Name string }

func (i ionosDNS) call(ctx context.Context, method, path string, in, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	return apiCall(ctx, "IONOS", method, ionosAPI+path, map[string]string{"X-API-Key": i.key}, body, out)
}

func (i ionosDNS) list(ctx context.Context) (ids map[string]string, names []string, err error) {
	var z []ionosZone
	if err := i.call(ctx, "GET", "/zones", nil, &z); err != nil {
		return nil, nil, err
	}
	if len(z) == 0 {
		return nil, nil, errNoZones("IONOS")
	}
	ids = map[string]string{}
	for _, x := range z {
		ids[x.Name] = x.ID
		names = append(names, x.Name)
	}
	return ids, sorted(names), nil
}

func (i ionosDNS) zones(ctx context.Context) ([]string, error) {
	_, names, err := i.list(ctx)
	return names, err
}

func (i ionosDNS) Present(ctx context.Context, fqdn, value string) (func(context.Context) error, error) {
	ids, names, err := i.list(ctx)
	if err != nil {
		return nil, err
	}
	zone := zoneOf(names, fqdn)
	if zone == "" {
		return nil, errNoZone(fqdn, "IONOS")
	}
	base := "/zones/" + url.PathEscape(ids[zone])
	if err := i.call(ctx, "POST", base+"/records", []map[string]any{{"name": fqdn, "type": "TXT", "content": value, "ttl": 300}}, nil); err != nil {
		return nil, err
	}
	return func(ctx context.Context) error {
		var z struct {
			Records []struct{ ID, Name, Type, Content string }
		}
		if err := i.call(ctx, "GET", base+"?"+url.Values{"recordName": {fqdn}, "recordType": {"TXT"}}.Encode(), nil, &z); err != nil {
			return err
		}
		for _, r := range z.Records { // IONOS renvoie la valeur entre guillemets
			if r.Type == "TXT" && strings.EqualFold(r.Name, fqdn) && strings.Trim(r.Content, `"`) == value {
				if err := i.call(ctx, "DELETE", base+"/records/"+url.PathEscape(r.ID), nil, nil); err != nil {
					return err
				}
			}
		}
		return nil
	}, nil
}
