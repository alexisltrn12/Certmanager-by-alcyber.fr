package server

import (
	"context"
	"crypto/sha1"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Variable pour que les tests puissent viser un faux service. Comptes européens seulement.
var ovhAPI = "https://api.eu.ovhcloud.com/1.0"

// ovhDNS utilise une clé limitée à trois droits : GET /domain/zone, POST et DELETE /domain/zone/*.
type ovhDNS struct{ appKey, appSecret, consumerKey string }

func (o ovhDNS) call(ctx context.Context, method, path string, in, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	// L'heure est signée : celle d'OVHcloud évite un refus quand l'horloge du serveur est décalée.
	var now int64
	if err := apiCall(ctx, "OVHcloud", "GET", ovhAPI+"/auth/time", nil, nil, &now); err != nil {
		return err
	}
	ts := strconv.FormatInt(now, 10)
	sum := sha1.Sum([]byte(strings.Join([]string{o.appSecret, o.consumerKey, method, ovhAPI + path, string(body), ts}, "+")))
	return apiCall(ctx, "OVHcloud", method, ovhAPI+path, map[string]string{
		"X-Ovh-Application": o.appKey, "X-Ovh-Consumer": o.consumerKey, "X-Ovh-Timestamp": ts,
		"X-Ovh-Signature": fmt.Sprintf("$1$%x", sum)}, body, out)
}

func (o ovhDNS) zones(ctx context.Context) ([]string, error) {
	var z []string
	if err := o.call(ctx, "GET", "/domain/zone", nil, &z); err != nil {
		return nil, err
	}
	if len(z) == 0 {
		return nil, errNoZones("OVHcloud")
	}
	return sorted(z), nil
}

func (o ovhDNS) Present(ctx context.Context, fqdn, value string) (func(context.Context) error, error) {
	zones, err := o.zones(ctx)
	if err != nil {
		return nil, err
	}
	zone := zoneOf(zones, fqdn)
	if zone == "" {
		return nil, errNoZone(fqdn, "OVHcloud")
	}
	base := "/domain/zone/" + url.PathEscape(zone)
	var rec struct {
		ID int64 `json:"id"`
	}
	if err := o.call(ctx, "POST", base+"/record", map[string]any{"fieldType": "TXT", "subDomain": fqdn[:len(fqdn)-len(zone)-1], "target": value, "ttl": 60}, &rec); err != nil {
		return nil, err
	}
	// Sans « refresh », OVHcloud garde le changement sans le publier.
	refresh := func(ctx context.Context) error { return o.call(ctx, "POST", base+"/refresh", nil, nil) }
	cleanup := func(ctx context.Context) error {
		if err := o.call(ctx, "DELETE", base+"/record/"+strconv.FormatInt(rec.ID, 10), nil, nil); err != nil {
			return err
		}
		return refresh(ctx)
	}
	if err := refresh(ctx); err != nil {
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		cleanup(c)
		return nil, err
	}
	return cleanup, nil
}
