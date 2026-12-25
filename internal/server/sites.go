package server

import (
	"fmt"
	"net/http"
	"path"
	"regexp"
	"slices"
	"time"

	"certmanager/internal/pki"
	"certmanager/internal/proto"
)

// Sites déjà en service, trouvés dans la configuration de Nginx ou d'Apache.
//
// L'agent propose un changement précis et lui donne un identifiant. Le serveur ne peut que renvoyer cette
// proposition : l'agent la recalcule et refuse si elle a changé. Aucun chemin ne vient donc du serveur ni du navigateur.

type foundSite struct {
	proto.Site            // sans DER, remplacé par Current
	Current    *foundCert `json:"current,omitempty"`
}

// canManage dit si l'agent sait changer la configuration d'un site (1.18.0).
func canManage(version string) bool { return atLeast(version, 1, 18) }

// canDocker dit si l'agent sait le faire dans un conteneur (1.27.0).
func canDocker(version string) bool { return atLeast(version, 1, 27) }

func clipAll(list []string, n, size int) []string {
	out := []string{}
	for _, x := range list[:min(len(list), n)] {
		out = append(out, clip(x, size))
	}
	return out
}

var agentPath = regexp.MustCompile(`^/[A-Za-z0-9._/@+-]{1,400}$`)

func (rep *discoveryReport) addSites(in *proto.Discovery) {
	for _, x := range in.Sites[:min(len(in.Sites), proto.MaxSites)] {
		if x.Kind != "nginx" && x.Kind != "apache" {
			continue
		}
		f := foundSite{Site: proto.Site{ID: clip(x.ID, 64), Kind: x.Kind, Container: clip(x.Container, 200), Problem: clip(x.Problem, 1000), Names: clipAll(x.Names, 100, 253), Extra: clipAll(x.Extra, 100, 253),
			Listen: clipAll(x.Listen, 20, 100), KeyType: clip(x.KeyType, 10), Cert: clip(x.Cert, 400), Key: clip(x.Key, 400), Chain: clip(x.Chain, 400),
			NewCert: clip(x.NewCert, 400), NewKey: clip(x.NewKey, 400), NewChain: clip(x.NewChain, 400)}}
		for _, e := range x.Edits[:min(len(x.Edits), 100)] {
			f.Edits = append(f.Edits, proto.Edit{File: clip(e.File, 400), Line: e.Line, Before: clip(e.Before, 500), After: clip(e.After, 500)})
		}
		if c, err := describe(x.DER, nil); err == nil {
			f.Current = &c
		}
		if !slices.Contains([]string{"ecdsa", "rsa4096"}, f.KeyType) {
			f.KeyType = "rsa2048"
		}
		if f.Problem != "" || f.Current == nil || len(f.Names) == 0 || !agentPath.MatchString(f.NewCert) || !agentPath.MatchString(f.NewKey) {
			f.ID = ""
		}
		rep.Sites = append(rep.Sites, f)
	}
	rep.SiteNotes = clipAll(in.SiteNotes, 10, 1000)
	for _, x := range in.Certbot[:min(len(in.Certbot), 200)] {
		rep.Certbot = append(rep.Certbot, proto.Certbot{Name: clip(x.Name, 253), UsedBy: clipAll(x.UsedBy, 10, 400)})
	}
}

type siteView struct {
	foundSite
	DeployID string `json:"deployId,omitempty"` // installation qui gère déjà ce site, ou qui est en cours
}

// feeds dit si cette installation écrit le fichier que le site utilise, ou va le remplacer.
// Une installation « Fichiers » ne nomme pas de conteneur, mais peut écrire dans un dossier qu'il monte : x.Cert est
// alors le chemin de la machine.
func (d *Deployment) feeds(agent string, x foundSite) bool {
	if d.AgentID != agent || x.Cert == "" || d.Params["container"] != x.Container && d.Kind != "files" {
		return false
	}
	return d.Params["cert_path"] != "" && path.Clean(d.Params["cert_path"]) == x.Cert || d.Params["old_cert"] == x.Cert
}

// siteDeploy cherche l'installation liée à ce site.
func siteDeploy(db *DB, agent string, x foundSite) *Deployment {
	for _, d := range db.Deployments {
		if d.feeds(agent, x) {
			return d
		}
	}
	return nil
}

func sitesView(db *DB, agent string, r *discoveryReport) []siteView {
	out := []siteView{}
	for _, x := range r.Sites {
		v := siteView{foundSite: x}
		if d := siteDeploy(db, agent, x); d != nil {
			v.DeployID = d.ID
		}
		out = append(out, v)
	}
	return out
}

// manageable compte les sites que l'agent propose de gérer.
func (s *Server) manageable(db *DB, agent string) int {
	s.disco.mu.Lock()
	defer s.disco.mu.Unlock()
	r, n := s.disco.data.Agents[agent], 0
	if r == nil {
		return 0
	}
	for _, x := range r.Sites {
		if x.ID != "" && siteDeploy(db, agent, x) == nil {
			n++
		}
	}
	return n
}

func (s *Server) foundSite(agent, id string) (foundSite, bool) {
	s.disco.mu.Lock()
	defer s.disco.mu.Unlock()
	if r := s.disco.data.Agents[agent]; r != nil && id != "" {
		for _, x := range r.Sites {
			if x.ID == id {
				return x, true
			}
		}
	}
	return foundSite{}, false
}

// testSource dit si une source délivre des certificats d'essai, que les navigateurs refusent.
func testSource(db *DB, issuer string) bool {
	return slices.ContainsFunc(db.Issuers, func(m ManagedIssuer) bool { return m.Name == issuer && m.Staging })
}

var errTestSource = bad("cette source délivre des certificats d'essai, refusés par les navigateurs")

// usable vérifie qu'un site peut présenter ce certificat sous ces noms.
func usable(db *DB, c *Certificate, names ...string) error {
	if c == nil {
		return errNotFound
	}
	v := c.Current()
	if v == nil {
		return bad("ce certificat n'a pas encore été délivré")
	}
	if testSource(db, c.Issuer) {
		return errTestSource
	}
	if v.revoked() {
		return errRevoked
	}
	if err := v.expired(); err != nil {
		return err
	}
	list, err := pki.ParseCerts([]byte(v.LeafPEM))
	if err != nil {
		return err
	}
	return pki.Covers(list[0], names)
}

// expired renvoie une erreur si le certificat n'est plus valable : l'installer couperait le service.
func (v *Version) expired() error {
	if time.Now().After(v.NotAfter) {
		return bad("ce certificat a expiré le %s", v.NotAfter.Format("02/01/2006"))
	}
	return nil
}

var errRevoked = bad("ce certificat est révoqué : attendez son remplaçant, ou renouvelez-le")

// siteManage accepte la proposition de l'agent, avec un certificat déjà géré ou un nouveau.
func (s *Server) siteManage(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct{ AgentID, SiteID, CertID, Issuer string }
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	db := s.store.View()
	a := db.Agents[in.AgentID]
	if a == nil {
		return nil, errNotFound
	}
	if !canManage(a.Version) {
		return nil, bad("mettez d'abord à jour l'agent de cette machine")
	}
	x, ok := s.foundSite(in.AgentID, in.SiteID)
	if !ok {
		return nil, bad("la configuration de ce site a changé : relancez l'analyse et vérifiez la nouvelle proposition")
	}
	issue := in.CertID == ""
	if issue {
		if s.issuer(in.Issuer) == nil {
			return nil, bad("choisissez une source de certificats")
		}
		if testSource(db, in.Issuer) {
			return nil, errTestSource
		}
		c, err := (&certInput{Name: s.siteCertName(db, x.Names[0], a.Name), Domains: x.Names, KeyType: x.KeyType}).toCert("issuer")
		if err != nil {
			return nil, err
		}
		c.Issuer, c.AutoRenew = in.Issuer, true
		if err := s.createCert(c); err != nil {
			return nil, err
		}
		in.CertID = c.ID
	}
	p := map[string]string{"site_id": x.ID, "site_name": x.Names[0], "cert_path": x.NewCert, "key_path": x.NewKey, "old_cert": x.Cert, "old_key": x.Key}
	if x.Chain != "" {
		p["chain_path"], p["old_chain"] = x.NewChain, x.Chain
	}
	if x.Container != "" {
		p["container"] = x.Container
	}
	dep := &Deployment{ID: newID(), CertID: in.CertID, AgentID: a.ID, Kind: x.Kind, Params: p, Generation: 1, Status: "pending", UpdatedAt: time.Now().UTC()}
	name := ""
	err := s.store.Update(func(d *DB) error {
		c := d.Certificates[in.CertID]
		if c == nil || d.Agents[a.ID] == nil {
			return errNotFound
		}
		if !issue {
			if err := usable(d, c, x.Names...); err != nil {
				return err
			}
		}
		for id, o := range d.Deployments {
			// Deux conteneurs peuvent se servir du même certificat : ce sont deux sites.
			if o.AgentID != a.ID || !o.feeds(a.ID, x) && o.Params["cert_path"] != x.NewCert {
				continue
			}
			if o.Params["site_id"] == "" || o.AppliedID != "" || o.Status != "failed" {
				return bad("ce site est déjà géré, ou son installation est en cours")
			}
			delete(d.Deployments, id) // un essai refusé, que celui-ci remplace
		}
		name = c.Name
		d.Deployments[dep.ID] = dep
		return nil
	})
	if err != nil {
		if issue {
			s.store.Update(func(d *DB) error { delete(d.Certificates, in.CertID); return nil })
		}
		return nil, err
	}
	s.eventBy(r, "info", "Gestion du site %s sur %s demandée par %s, avec le certificat %s", x.Names[0], a.Name, s.who(r), name)
	if issue {
		s.startIssue(in.CertID)
	}
	return map[string]string{"id": dep.ID, "certId": in.CertID}, nil
}

func (s *Server) siteCertName(db *DB, site, agent string) string {
	name := site
	for i := 1; db.nameTaken(name); i++ {
		if name = fmt.Sprintf("%s (%s)", site, agent); i > 1 {
			name = fmt.Sprintf("%s (%s, %d)", site, agent, i)
		}
	}
	return name
}

// siteUndo demande à l'agent de remettre l'ancien certificat du site. L'installation est retirée une fois que c'est fait.
func (s *Server) siteUndo(_ http.ResponseWriter, r *http.Request) (any, error) {
	site, agent := "", ""
	err := s.store.Update(func(d *DB) error {
		x := d.Deployments[r.PathValue("id")]
		if x == nil {
			return errNotFound
		}
		a := d.Agents[x.AgentID]
		if x.Params["site_id"] == "" || x.AppliedID == "" || a == nil {
			return bad("rien à remettre : le site n'avait pas été modifié")
		}
		if x.Params["undo"] != "" {
			return bad("un retour à l'ancien certificat est en cours")
		}
		if x.OldGone {
			return bad("l'ancien certificat n'est plus sur cette machine")
		}
		x.Params["undo"] = "1"
		x.Generation++
		x.Status, x.Message, x.UpdatedAt = "pending", "", time.Now().UTC()
		site, agent = x.Params["site_name"], a.Name
		return nil
	})
	if err == nil {
		s.eventBy(r, "warn", "Retour à l'ancien certificat du site %s sur %s demandé par %s", site, agent, s.who(r))
	}
	return nil, err
}
