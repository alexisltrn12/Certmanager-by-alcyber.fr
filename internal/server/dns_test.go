package server

import (
	"context"
	"crypto/sha1"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeDNS imite l'API d'un fournisseur. published donne les valeurs TXT vues par le public pour chaque nom complet.
type fakeDNS struct {
	provider  string
	keys      map[string]any
	published func(name string) []string
	broken    *bool // la publication échoue
}

func serveFake(t *testing.T, target *string, h http.HandlerFunc) string {
	srv := httptest.NewServer(h)
	old := *target
	*target = srv.URL
	t.Cleanup(func() { *target = old; srv.Close() })
	return srv.URL
}

func answer(w http.ResponseWriter, code int, v any) {
	w.WriteHeader(code)
	if v != nil {
		json.NewEncoder(w).Encode(v)
	}
}

const kept = "valeur-à-garder" // déjà présente sur _acme-challenge.exemple.fr

func fakeOVH(t *testing.T) fakeDNS {
	type rec struct{ zone, name, value string }
	recs, live := map[int]rec{1: {"exemple.fr", "_acme-challenge", kept}}, []rec{{"exemple.fr", "_acme-challenge", kept}}
	next, broken := 2, false
	const now = 1700000000 // horloge du fournisseur, loin de celle du serveur
	var base string
	base = serveFake(t, &ovhAPI, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth/time" {
			answer(w, 200, now)
			return
		}
		body, _ := io.ReadAll(r.Body)
		sum := sha1.Sum([]byte("secret-app+consumer-key+" + r.Method + "+" + base + r.URL.String() + "+" + string(body) + "+" + strconv.Itoa(now)))
		if r.Header.Get("X-Ovh-Application") != "application-key" || r.Header.Get("X-Ovh-Consumer") != "consumer-key" || r.Header.Get("X-Ovh-Signature") != fmt.Sprintf("$1$%x", sum) {
			answer(w, 403, map[string]string{"message": "Invalid signature", "class": "Client::Forbidden"})
			return
		}
		p := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		switch {
		case r.Method == "GET" && len(p) == 2:
			answer(w, 200, []string{"exemple.fr", "sous.exemple.fr", "autre.fr"})
		case r.Method == "POST" && len(p) == 4 && p[3] == "record":
			var in struct{ FieldType, SubDomain, Target string }
			json.Unmarshal(body, &in)
			if in.FieldType != "TXT" {
				t.Error("type", in.FieldType)
			}
			recs[next] = rec{p[2], in.SubDomain, in.Target}
			answer(w, 200, map[string]any{"id": next})
			next++
		case r.Method == "POST" && len(p) == 4 && p[3] == "refresh":
			if broken {
				answer(w, 500, map[string]string{"message": "Internal error"})
				return
			}
			live = nil
			for _, x := range recs {
				live = append(live, x)
			}
			answer(w, 200, nil)
		case r.Method == "DELETE" && len(p) == 5:
			id, _ := strconv.Atoi(p[4])
			delete(recs, id)
			answer(w, 200, nil)
		default:
			t.Error("appel hors des droits demandés :", r.Method, r.URL)
			answer(w, 403, nil)
		}
	})
	return fakeDNS{"ovh", map[string]any{"appKey": "application-key", "appSecret": "secret-app", "consumerKey": "consumer-key"}, func(name string) (out []string) {
		for _, x := range live {
			if x.name+"."+x.zone == name {
				out = append(out, x.value)
			}
		}
		return
	}, &broken}
}

func fakeGandi(t *testing.T) fakeDNS {
	sets := map[string][]string{"_acme-challenge.exemple.fr": {kept}}
	serveFake(t, &gandiAPI, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer jeton-gandi" {
			answer(w, 401, map[string]any{"code": 401, "message": "The server could not verify that you authorized", "cause": "Unauthorized"})
			return
		}
		p := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		zones := map[string][]string{"": {"exemple.fr"}, "org": {"sous.exemple.fr", "autre.fr"}}
		switch {
		case p[0] == "organization":
			answer(w, 200, []map[string]string{{"id": "org", "name": "Société"}})
		case len(p) == 2:
			out := []map[string]string{}
			for _, z := range zones[r.URL.Query().Get("sharing_id")] {
				out = append(out, map[string]string{"fqdn": z})
			}
			answer(w, 200, out)
		case !slices.Contains(append(zones[""], zones["org"]...), p[2]):
			answer(w, 403, map[string]any{"code": 403, "message": "Access was denied to this resource."})
		case len(p) == 3:
			answer(w, 200, map[string]string{"fqdn": p[2]})
		default:
			name := p[4] + "." + p[2]
			switch r.Method {
			case "GET":
				if sets[name] == nil {
					answer(w, 404, map[string]any{"code": 404, "message": "Can't find the DNS record"})
					return
				}
				var quoted []string
				for _, v := range sets[name] {
					quoted = append(quoted, `"`+v+`"`)
				}
				answer(w, 200, map[string]any{"rrset_ttl": 600, "rrset_values": quoted})
			case "PUT":
				var in struct {
					TTL    int      `json:"rrset_ttl"`
					Values []string `json:"rrset_values"`
				}
				json.NewDecoder(r.Body).Decode(&in)
				if in.TTL < 300 || len(in.Values) == 0 {
					answer(w, 400, nil)
					return
				}
				sets[name] = nil
				for _, v := range in.Values {
					sets[name] = append(sets[name], strings.Trim(v, `"`))
				}
				answer(w, 201, map[string]string{"message": "DNS Record Created"})
			case "DELETE":
				delete(sets, name)
				answer(w, 204, nil)
			}
		}
	})
	return fakeDNS{"gandi", map[string]any{"token": "jeton-gandi"}, func(name string) []string { return sets[name] }, nil}
}

func fakeIONOS(t *testing.T) fakeDNS {
	type rec struct{ ID, Name, Type, Content string }
	zones := []ionosZone{{"z1", "exemple.fr"}, {"z2", "sous.exemple.fr"}, {"z3", "autre.fr"}}
	recs, n := map[string][]rec{"z1": {{"r0", "_acme-challenge.exemple.fr", "TXT", `"` + kept + `"`}}}, 0
	serveFake(t, &ionosAPI, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "prefixe.secret" {
			answer(w, 401, []map[string]string{{"code": "UNAUTHORIZED", "message": "The customer is not authorized to do this operation."}})
			return
		}
		p := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		switch {
		case len(p) == 1:
			out := []map[string]string{}
			for _, z := range zones {
				out = append(out, map[string]string{"id": z.ID, "name": z.Name, "type": "NATIVE"})
			}
			answer(w, 200, out)
		case r.Method == "GET":
			answer(w, 200, map[string]any{"id": p[1], "records": recs[p[1]]})
		case r.Method == "POST":
			var in []rec
			if json.NewDecoder(r.Body).Decode(&in) != nil {
				answer(w, 400, []map[string]string{{"code": "INVALID_DATA"}})
				return
			}
			for _, x := range in {
				n++
				recs[p[1]] = append(recs[p[1]], rec{"r" + strconv.Itoa(n), x.Name, x.Type, `"` + x.Content + `"`})
			}
			answer(w, 201, nil)
		case r.Method == "DELETE":
			recs[p[1]] = slices.DeleteFunc(recs[p[1]], func(x rec) bool { return x.ID == p[3] })
			answer(w, 200, nil)
		}
	})
	return fakeDNS{"ionos", map[string]any{"token": "prefixe.secret"}, func(name string) (out []string) {
		for _, list := range recs {
			for _, x := range list {
				if x.Name == name {
					out = append(out, strings.Trim(x.Content, `"`))
				}
			}
		}
		return
	}, nil}
}

func TestDNSProviders(t *testing.T) {
	for _, start := range []func(*testing.T) fakeDNS{fakeOVH, fakeGandi, fakeIONOS} {
		f := start(t)
		t.Run(f.provider, func(t *testing.T) {
			s, c := newTest(t)
			add := func(name string, keys map[string]any) (int, map[string]any) {
				in := map[string]any{"name": name, "email": "a@exemple.fr", "provider": f.provider}
				for k, v := range keys {
					in[k] = v
				}
				return c.call("POST", "/api/sources", in)
			}
			wrong := map[string]any{}
			for k := range f.keys {
				wrong[k] = "mauvaise.cle"
			}
			if code, out := add("fausse", wrong); code == 200 || !strings.Contains(fmt.Sprint(out), "a refusé la clé") {
				t.Fatal("clé fausse :", code, out)
			}
			code, out := add("Source", f.keys)
			if code != 200 || fmt.Sprint(out["zones"]) != "[autre.fr exemple.fr sous.exemple.fr]" {
				t.Fatal(code, out)
			}
			_, st := c.call("GET", "/api/state", nil)
			if v := st["issuers"].([]any)[0].(map[string]any); v["type"] != "managed" || v["provider"] != f.provider || v["letsEncrypt"] != true {
				t.Error(v)
			}
			if b, _ := json.Marshal([]any{st, s.store.View().Issuers}); strings.Contains(string(b), fmt.Sprint(f.keys["token"])) || strings.Contains(string(b), "secret-app") {
				t.Error("clé lisible")
			}

			dns := s.issuer("Source").(*acmeIssuer).dns
			ctx := context.Background()
			check := func(name string, want ...string) {
				t.Helper()
				got := slices.Clone(f.published(name))
				slices.Sort(got)
				slices.Sort(want)
				if !slices.Equal(got, want) {
					t.Errorf("%s : %q au lieu de %q", name, got, want)
				}
			}
			// exemple.fr et *.exemple.fr publient deux valeurs sous le même nom.
			var clean []func(context.Context) error
			for _, x := range [][2]string{{"exemple.fr", "un"}, {"exemple.fr", "deux"}, {"a.sous.exemple.fr", "trois"}} {
				done, err := dns.Present(ctx, "_acme-challenge."+x[0], x[1])
				if err != nil {
					t.Fatal(x, err)
				}
				clean = append(clean, done)
			}
			check("_acme-challenge.exemple.fr", kept, "un", "deux")
			check("_acme-challenge.a.sous.exemple.fr", "trois")
			for _, done := range clean {
				if err := done(ctx); err != nil {
					t.Error(err)
				}
			}
			check("_acme-challenge.exemple.fr", kept)
			check("_acme-challenge.a.sous.exemple.fr")
			for _, name := range []string{"absent.fr", "pas-exemple.fr"} {
				if _, err := dns.Present(ctx, "_acme-challenge."+name, "x"); err == nil {
					t.Error(name, "accepté")
				}
			}
			if f.broken != nil {
				*f.broken = true
				if _, err := dns.Present(ctx, "_acme-challenge.exemple.fr", "perdu"); err == nil {
					t.Error("publication en panne non signalée")
				}
				*f.broken = false
				if done, err := dns.Present(ctx, "_acme-challenge.autre.fr", "x"); err != nil || done(ctx) != nil {
					t.Error(err)
				}
				check("_acme-challenge.exemple.fr", kept)
			}

			// Changer la clé : refusée, l'ancienne reste ; acceptée, la source continue.
			change := func(keys map[string]any) int {
				in := map[string]any{"name": "Source"}
				for k, v := range keys {
					in[k] = v
				}
				code, _ := c.call("POST", "/api/sources/keys", in)
				return code
			}
			before := s.store.View().Issuers[0].TokenEnc
			if change(wrong) == 200 || s.store.View().Issuers[0].TokenEnc != before {
				t.Error("mauvaise clé enregistrée")
			}
			if change(f.keys) != 200 || s.store.View().Issuers[0].TokenEnc == before {
				t.Error("clé non remplacée")
			}
			if code, out := c.call("POST", "/api/sources/rename", map[string]any{"name": "Source", "newName": "Nouveau"}); code != 200 {
				t.Error(out)
			}
			if _, err := s.sourceDNS(s.store.View().Issuers[0]); err != nil {
				t.Error(err)
			}
		})
	}
}

func TestWaitDNS(t *testing.T) {
	want := map[string][]string{"a": {"1"}, "b": {"2"}}
	for _, x := range []struct {
		name          string
		ready         int // nombre d'essais avant que la valeur soit visible
		answered      bool
		min, max, end time.Duration
	}{
		{"visible au troisième essai", 3, true, 20, 150, 1000},
		{"jamais visible", 1 << 30, true, 300, 600, 300},
		{"serveurs injoignables", 1 << 30, false, 100, 250, 1000},
	} {
		tries, start := 0, time.Now()
		err := waitDNS(context.Background(), want, func(_ context.Context, fqdn string, v []string) (bool, bool) {
			if fqdn == "a" {
				tries++
			}
			return fqdn == "b" || tries >= x.ready, x.answered
		}, x.end*time.Millisecond, 100*time.Millisecond, 10*time.Millisecond)
		if d := time.Since(start); err != nil || d < x.min*time.Millisecond || d > x.max*time.Millisecond {
			t.Error(x.name, d, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if waitDNS(ctx, want, func(context.Context, string, []string) (bool, bool) { return false, true }, time.Hour, time.Hour, time.Hour) == nil {
		t.Error("annulation ignorée")
	}
}

// Un serveur DNS d'un domaine répond sans proposer la récursion : la réponse doit quand même être lue.
func TestLookupTXT(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			end := 12
			for end < n && buf[end] != 0 {
				end += int(buf[end]) + 1
			}
			end += 5
			out := append([]byte{}, buf[:end]...)
			binary.BigEndian.PutUint16(out[2:], 0x8400) // réponse faisant autorité
			clear(out[6:12])
			if strings.Contains(string(out), "present") {
				binary.BigEndian.PutUint16(out[6:], 2)
				for _, v := range []string{"un", "deux"} {
					out = append(out, 0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 60, 0, byte(len(v)+1), byte(len(v)))
					out = append(out, v...)
				}
			} else {
				out[3] = 3 // nom inconnu
			}
			pc.WriteTo(out, from)
		}
	}()
	got, err := lookupTXT(context.Background(), pc.LocalAddr().String(), "_acme-challenge.present.fr")
	if slices.Sort(got); err != nil || !slices.Equal(got, []string{"deux", "un"}) {
		t.Error(got, err)
	}
	_, err = lookupTXT(context.Background(), pc.LocalAddr().String(), "_acme-challenge.absent.fr")
	if e, ok := err.(*net.DNSError); !ok || !e.IsNotFound {
		t.Error(err)
	}
}
