package server

import (
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"certmanager/internal/pki"
	"certmanager/internal/proto"
)

// Remplacement de l'autorité que les agents reconnaissent (server-ca).
//
// Remplacement normal : la nouvelle autorité est créée, puis envoyée aux agents sur la connexion que l'ancienne protège
// encore. Le serveur bascule quand tous la connaissent, ou au bout de caWait. Il présente alors aussi la nouvelle
// autorité signée par l'ancienne : un agent en retard, même trop ancien pour la recevoir, reste relié jusqu'à la fin
// de l'ancienne.
//
// Autorité volée : rien de ce qu'elle signe ne prouve plus rien, et le voleur a pu lire l'accès des agents en se faisant
// passer pour le serveur. La bascule est immédiate, sans signature croisée, et tous les accès sont suspendus : chaque
// machine revient avec une commande qui contient l'empreinte de la nouvelle autorité, et reçoit un nouvel accès.

const (
	caWait      = 30 * 24 * time.Hour // attente maximale des agents en retard avant de basculer
	caKeep      = 90 * 24 * time.Hour // ensuite, l'ancienne reste reconnue : une sauvegarde d'avant reste utilisable
	caLastCall  = 60 * 24 * time.Hour // alerte si des agents dépendent encore de l'ancienne si près de sa fin
	caRetry     = 6 * time.Hour
	caNextLabel = "server-ca-next"
	relinkTTL   = 7 * 24 * time.Hour
)

// ServerCAState suit le remplacement. L'autorité en service, elle, reste dans server-ca.crt et server-ca.key.
type ServerCAState struct {
	Next       *NextCA   `json:"next,omitempty"`
	Switching  bool      `json:"switching,omitempty"` // écriture des fichiers commencée : à refaire si le serveur s'arrête
	Previous   string    `json:"previous,omitempty"`  // ancienne autorité, encore reconnue par des agents
	Cross      string    `json:"cross,omitempty"`     // autorité en service, signée par Previous
	SwitchedAt time.Time `json:"switchedAt,omitzero"`
	Warned     bool      `json:"warned,omitempty"`
	Retired    []string  `json:"retired,omitempty"` // empreintes que les agents doivent oublier
	Relink     []Token   `json:"relink,omitempty"`
}

type NextCA struct {
	PEM    string    `json:"pem"`
	KeyEnc string    `json:"keyEnc"`
	From   string    `json:"from"`            // autorité à remplacer
	Cross  string    `json:"cross,omitempty"` // PEM signée par From
	Since  time.Time `json:"since"`
	Stolen bool      `json:"stolen,omitempty"`
}

func (db *DB) serverCA() ServerCAState {
	if db.ServerCA == nil {
		return ServerCAState{}
	}
	return *db.ServerCA
}

func (d *DB) editServerCA() *ServerCAState {
	if d.ServerCA == nil {
		d.ServerCA = &ServerCAState{}
	}
	return d.ServerCA
}

func (st *ServerCAState) retire(certPEM string) {
	if fp := pemSHA256(certPEM); fp != "" && !slices.Contains(st.Retired, fp) {
		st.Retired = append(st.Retired, fp)
		st.Retired = st.Retired[max(0, len(st.Retired)-20):]
	}
}

func onePEM(s string) *x509.Certificate {
	c, err := pki.ParseCerts([]byte(s))
	if err != nil {
		return nil
	}
	return c[0]
}

func pemSHA256(s string) string {
	if c := onePEM(s); c != nil {
		return pki.SHA256(c)
	}
	return ""
}

// ---- Fichiers ----

// installNext écrit la nouvelle autorité dans les fichiers de l'ancienne. En cas d'échec, l'ancienne est remise.
func (s *Server) installNext(n *NextCA) (*localCA, error) {
	plain, err := s.store.Unseal(n.KeyEnc, caNextLabel)
	if err != nil {
		return nil, err
	}
	key, err := pki.ParseKey([]byte(plain))
	if err != nil {
		return nil, err
	}
	if err := checkPair(n.PEM, plain); err != nil {
		return nil, err
	}
	crt, keyPath := s.cfg.serverCAFiles()
	s.caFiles.Lock()
	defer s.caFiles.Unlock()
	oldCrt, err1 := os.ReadFile(crt)
	oldKey, err2 := os.ReadFile(keyPath)
	if err := errors.Join(err1, err2); err != nil {
		return nil, err
	}
	err = WriteFileAtomic(keyPath, s.store.sealCAKey([]byte(plain)), 0o600)
	if err == nil {
		err = WriteFileAtomic(crt, []byte(n.PEM), 0o644)
	}
	if err != nil {
		return nil, errors.Join(err, WriteFileAtomic(keyPath, oldKey, 0o600), WriteFileAtomic(crt, oldCrt, 0o644))
	}
	return &localCA{onePEM(n.PEM), key, serverCADays}, nil
}

// switched note la bascule dans la base, une fois les fichiers écrits.
func switched(d *DB) {
	st := d.editServerCA()
	n := st.Next
	if n == nil {
		return
	}
	st.retire(st.Previous)
	st.Previous, st.Cross = n.From, n.Cross
	if n.Stolen {
		st.retire(n.From)
		st.Previous, st.Cross = "", ""
		// Les accès et les commandes d'ajout ont pu être lus par le voleur.
		d.Tokens, st.Relink = nil, nil
		for _, a := range d.Agents {
			a.Suspended, a.RelinkHash = true, ""
		}
	}
	st.Next, st.Switching, st.Warned, st.SwitchedAt = nil, false, false, time.Now().UTC()
}

// resumeServerCA termine, au démarrage, un remplacement interrompu par un arrêt.
func (s *Server) resumeServerCA() error {
	st := s.store.View().serverCA()
	if st.Next == nil || !st.Switching {
		return nil
	}
	if _, err := s.installNext(st.Next); err != nil {
		return fmt.Errorf("remplacement interrompu de l'autorité interne : %w", err)
	}
	return s.store.Update(func(d *DB) error { switched(d); return nil })
}

// matchServerCA écarte ce qui ne correspond pas à l'autorité lue : fichiers changés à la main, ou sauvegarde faite pendant
// une bascule, avec la base d'avant et les fichiers d'après.
func (s *Server) matchServerCA(ca *x509.Certificate) error {
	st, fp := s.store.View().serverCA(), pki.SHA256(ca)
	done := st.Next != nil && pemSHA256(st.Next.PEM) == fp
	lost := st.Next != nil && !done && pemSHA256(st.Next.From) != fp
	cross := onePEM(st.Cross)
	stale := !done && st.Previous != "" && (cross == nil || !ca.Equal(cross) && string(cross.RawSubjectPublicKeyInfo) != string(ca.RawSubjectPublicKeyInfo))
	// Une ancienne autorité remise en service ne doit plus être retirée des agents.
	back := slices.Contains(st.Retired, fp)
	if !done && !lost && !stale && !back {
		return nil
	}
	return s.store.Update(func(d *DB) error {
		x := d.editServerCA()
		if done {
			switched(d)
		}
		if lost {
			x.Next, x.Switching = nil, false
		}
		if stale {
			x.Previous, x.Cross = "", ""
		}
		x.Retired = slices.DeleteFunc(x.Retired, func(o string) bool { return o == fp })
		return nil
	})
}

// ---- Déroulement ----

// prepareCA crée la nouvelle autorité. Elle ne sert encore à rien, sauf à être connue des agents.
func (s *Server) prepareCA(stolen bool, years int) error {
	cur := s.tls.authority()
	now := time.Now().UTC()
	// Un nom différent : deux autorités de même nom se confondent dans certains programmes.
	ca, key, err := pki.NewCAFor(serverCAName+" "+now.Format("2006-01-02")+" "+newID()[:4], years)
	if err != nil {
		return err
	}
	kp, err := pki.KeyPEM(key)
	if err != nil {
		return err
	}
	n := &NextCA{PEM: pki.CertPEM(ca), KeyEnc: s.store.Seal(kp, caNextLabel), From: pki.CertPEM(cur.cert), Since: now, Stolen: stolen}
	if !stolen && now.Before(cur.cert.NotAfter) {
		x, err := pki.CrossSign(cur.cert, cur.key, ca)
		if err != nil {
			return err
		}
		n.Cross = pki.CertPEM(x)
	}
	return s.store.Update(func(d *DB) error {
		st := d.editServerCA()
		if st.Next != nil { // déjà envoyée à des agents, mais jamais mise en service
			st.retire(st.Next.PEM)
		}
		st.Next, st.Switching = n, false
		return nil
	})
}

func (s *Server) switchCA() error {
	n := s.store.View().serverCA().Next
	if n == nil {
		return nil
	}
	if err := s.store.Update(func(d *DB) error { d.editServerCA().Switching = true; return nil }); err != nil {
		return err
	}
	ca, err := s.installNext(n)
	if err != nil {
		return errors.Join(err, s.store.Update(func(d *DB) error {
			st := d.editServerCA()
			st.Switching = false
			if n.Stolen { // elle ne doit pas être envoyée aux agents par l'ancienne connexion
				st.Next = nil
			}
			return nil
		}))
	}
	if err := s.store.Update(func(d *DB) error { switched(d); return nil }); err != nil {
		return err // Switching est resté : le prochain démarrage termine
	}
	s.tls.use(ca, s.store.View().serverCA())
	return nil
}

func (s *Server) tickServerCA(now time.Time) {
	if !s.tls.internal() {
		return
	}
	s.caOp.Lock()
	defer s.caOp.Unlock()
	if now.Before(s.caNextTry) {
		return
	}
	if err := s.stepServerCA(now); err != nil {
		s.caNextTry = now.Add(caRetry)
		s.event("error", "Échec du remplacement de l'autorité interne : %v", err)
	}
}

func (s *Server) stepServerCA(now time.Time) error {
	db := s.store.View()
	st, cur := db.serverCA(), s.tls.authority().cert
	switch {
	case st.Next != nil:
		late := s.lateAgents(db)
		// Certains agents ne reviendront peut-être jamais : passé ce délai, la signature croisée prend le relais.
		if len(late) > 0 && now.Sub(st.Next.Since) < caWait && now.Before(cur.NotAfter.Add(-7*24*time.Hour)) {
			return nil
		}
		if err := s.switchCA(); err != nil {
			return err
		}
		if len(late) > 0 {
			s.event("warn", "Autorité interne remplacée. Ces serveurs ne connaissent pas encore la nouvelle : %s", lateNames(late))
		} else {
			s.event("info", "Autorité interne remplacée, tous les serveurs connaissent la nouvelle")
		}
	case now.After(caDue(cur)):
		if err := s.prepareCA(false, caYears(cur)); err != nil {
			return err
		}
		s.event("info", "Nouvelle autorité interne créée, l'actuelle expire le %s. Les agents la reçoivent avant le changement", cur.NotAfter.Format("02/01/2006"))
	case st.Previous != "":
		prev := onePEM(st.Previous)
		late := s.lateAgents(db)
		if prev == nil || now.After(prev.NotAfter) || len(late) == 0 && now.Sub(st.SwitchedAt) > caKeep {
			if err := s.store.Update(func(d *DB) error {
				x := d.editServerCA()
				x.retire(x.Previous)
				x.Previous, x.Cross = "", ""
				return nil
			}); err != nil {
				return err
			}
			s.tls.use(nil, s.store.View().serverCA())
			s.event("info", "Ancienne autorité interne retirée")
		} else if len(late) > 0 && !st.Warned && prev.NotAfter.Sub(now) < caLastCall {
			if err := s.store.Update(func(d *DB) error { d.editServerCA().Warned = true; return nil }); err != nil {
				return err
			}
			s.event("error", "L'ancienne autorité interne expire le %s. Ces serveurs ne connaissent pas la nouvelle et ne pourront plus se connecter : %s",
				prev.NotAfter.Format("02/01/2006"), lateNames(late))
		}
	}
	return nil
}

// caDue est la date de création de la remplaçante : un an avant la fin, moins si l'autorité dure peu.
func caDue(c *x509.Certificate) time.Time {
	return c.NotAfter.Add(-min(365*24*time.Hour, c.NotAfter.Sub(c.NotBefore)/4))
}

// caChoices liste les durées proposées, en années. La première vaut pour qui ne choisit pas.
var caChoices = []int{10, 20, 50}

var errCAYears = bad("choisissez une durée de 10, 20 ou 50 ans")

// caYears retrouve la durée choisie pour une autorité : sa remplaçante durera autant.
func caYears(c *x509.Certificate) int {
	y := int(c.NotAfter.Sub(c.NotBefore).Hours()/24/365.25 + 0.5)
	if !slices.Contains(caChoices, y) { // autorité déposée à la main
		return caChoices[0]
	}
	return y
}

// caUnused est vrai tant qu'aucune machine ne connaît l'autorité, ni aucune commande d'ajout son empreinte.
func (s *Server) caUnused(db *DB) bool {
	st := db.serverCA()
	return s.tls.internal() && len(db.Agents) == 0 && len(db.Tokens) == 0 && st.Next == nil && st.Previous == ""
}

// chooseCAYears donne à l'autorité créée au démarrage la durée choisie à la première connexion. Elle garde sa clé et son
// nom : le certificat que le navigateur vient d'accepter reste en service, sans nouvelle alerte.
func (s *Server) chooseCAYears(years int) error {
	s.caOp.Lock()
	defer s.caOp.Unlock()
	if !s.caUnused(s.store.View()) {
		return bad("l'autorité interne sert déjà : remplacez-la dans « Réglages »")
	}
	cur := s.tls.authority()
	if caYears(cur.cert) == years {
		return nil
	}
	ca, err := pki.SelfSign(cur.key, cur.cert.Subject.CommonName, years)
	if err != nil {
		return err
	}
	crt, _ := s.cfg.serverCAFiles()
	s.caFiles.Lock()
	err = WriteFileAtomic(crt, []byte(pki.CertPEM(ca)), 0o644)
	s.caFiles.Unlock()
	if err != nil {
		return err
	}
	s.tls.extend(ca)
	return nil
}

// ---- Agents ----

type lateAgent struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Why  string `json:"why"` // suspended | version | offline | wait
}

func lateNames(list []lateAgent) string {
	var out []string
	for _, a := range list[:min(len(list), 20)] {
		out = append(out, a.Name)
	}
	if n := len(list) - len(out); n > 0 {
		out = append(out, fmt.Sprintf("+ %d", n))
	}
	return strings.Join(out, ", ")
}

// lateAgents liste ceux qui ne reconnaissent pas encore l'autorité à venir ou, après la bascule, celle en service.
func (s *Server) lateAgents(db *DB) []lateAgent {
	out := []lateAgent{}
	want := s.tls.caFingerprint()
	if n := db.serverCA().Next; n != nil {
		want = pemSHA256(n.PEM)
	}
	for _, a := range db.Agents {
		switch {
		case a.Suspended:
			out = append(out, lateAgent{a.ID, a.Name, "suspended"})
		case slices.Contains(a.CAs, want) || len(a.CAs) > 0 && !s.concerned(db, a):
		case time.Since(a.LastSeen) > offlineAfter:
			out = append(out, lateAgent{a.ID, a.Name, "offline"})
		case !atLeast(a.Version, 1, 21):
			out = append(out, lateAgent{a.ID, a.Name, "version"})
		default:
			out = append(out, lateAgent{a.ID, a.Name, "wait"})
		}
	}
	slices.SortFunc(out, func(x, y lateAgent) int { return strings.Compare(x.Name, y.Name) })
	return out
}

// concerned est faux pour un agent qui passe par un proxy ayant son propre certificat : il ne voit jamais cette autorité.
func (s *Server) concerned(db *DB, a *Agent) bool {
	st := db.serverCA()
	known := append([]string{s.tls.caFingerprint(), pemSHA256(st.Previous)}, st.Retired...)
	return slices.ContainsFunc(a.CAs, func(c string) bool { return slices.Contains(known, c) })
}

// trustFor dit à un agent, à chaque passage, quelles autorités ajouter et lesquelles oublier.
func (s *Server) trustFor(db *DB, a *Agent) *proto.Trust {
	if a == nil || !s.tls.internal() || !s.concerned(db, a) {
		return nil
	}
	st, t := db.serverCA(), &proto.Trust{}
	want := []string{pki.CertPEM(s.tls.authority().cert)}
	if st.Next != nil && !st.Next.Stolen {
		want = append(want, st.Next.PEM)
	}
	for _, p := range want {
		if !slices.Contains(a.CAs, pemSHA256(p)) {
			t.Add += p
		}
	}
	for _, fp := range st.Retired {
		if slices.Contains(a.CAs, fp) {
			t.Drop = append(t.Drop, fp)
		}
	}
	if t.Add == "" && len(t.Drop) == 0 {
		return nil
	}
	return t
}

func clipCAs(in []string) []string {
	in = in[:min(len(in), 20)]
	for i, x := range in {
		in[i] = clip(x, 64)
	}
	return in
}

var errSuspended = httpError{403, "accès suspendu depuis le remplacement de l'autorité interne : lancez sur cette machine la commande donnée dans « Serveurs »"}

// agentRelink rend son accès à une machine déjà connue. Il faut à la fois son ancien accès et le code de la commande :
// le voleur de l'un des deux ne peut rien en faire.
func (s *Server) agentRelink(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in proto.RelinkRequest
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	id, secret, _ := strings.Cut(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), ".")
	h := hashToken(secret)
	// RelinkHash : l'agent s'est arrêté avant d'enregistrer le nouvel accès, et revient avec l'ancien.
	known := func(a *Agent) bool { return a != nil && secret != "" && (a.SecretHash == h || a.RelinkHash == h) }
	valid := func(d *DB) bool {
		st := d.serverCA()
		return slices.ContainsFunc(st.Relink, func(t Token) bool { return t.Hash == hashToken(in.Token) && time.Now().Before(t.ExpiresAt) })
	}
	check := func(d *DB) error {
		if !known(d.Agents[id]) {
			return httpError{401, "agent inconnu ou révoqué"}
		}
		if !valid(d) {
			return httpError{403, "code invalide ou expiré : reprenez la commande dans « Serveurs »"}
		}
		// La même commande sert pour toutes les machines : une copie ne doit pas prendre la place de l'originale.
		if m := d.Agents[id].Machine; m != nil && in.Machine != nil {
			if x := newMachine(in.Machine); !m.sameHardware(&x) {
				return errClone
			}
		}
		return nil
	}
	db := s.store.View()
	if err := check(db); err != nil {
		log.Printf("nouvelle liaison refusée depuis %s : %v", clientIP(r), err)
		return nil, err
	}
	if err := s.noteAddress(db.Agents[id], r); err != nil {
		return nil, err
	}
	fresh := newSecret()
	if err := s.store.Update(func(d *DB) error {
		if err := check(d); err != nil {
			return err
		}
		a := d.Agents[id]
		a.RelinkHash, a.SecretHash, a.Suspended, a.CAs, a.Machine = h, hashToken(fresh), false, nil, nil
		a.Version, a.LastSeen = clip(in.Version, 50), time.Now().UTC()
		return nil
	}); err != nil {
		return nil, err
	}
	s.eventBy(r, "info", "Serveur %s relié à nouveau depuis %s", db.Agents[id].Name, clientIP(r))
	return proto.EnrollResponse{AgentID: id, Secret: fresh}, nil
}

// ---- Interface ----

type serverCAView struct {
	Phase    string      `json:"phase"` // ok | sending | after
	Until    time.Time   `json:"until"`
	Renew    time.Time   `json:"renew"`
	Years    int         `json:"years"`
	SwitchBy *time.Time  `json:"switchBy"`
	OldUntil *time.Time  `json:"oldUntil"`
	Late     []lateAgent `json:"late"`
}

func (s *Server) serverCAView(db *DB) *serverCAView {
	if !s.tls.internal() {
		return nil
	}
	st, cur := db.serverCA(), s.tls.authority().cert
	v := &serverCAView{Phase: "ok", Until: cur.NotAfter, Renew: caDue(cur), Years: caYears(cur), Late: []lateAgent{}}
	if st.Next != nil {
		t := st.Next.Since.Add(caWait)
		v.Phase, v.SwitchBy = "sending", &t
	} else if prev := onePEM(st.Previous); prev != nil {
		v.Phase, v.OldUntil = "after", &prev.NotAfter
	}
	for _, a := range s.lateAgents(db) {
		// Une fois l'ancienne expirée, un agent en retard ne peut plus revenir seul.
		if v.Phase != "ok" || a.Why == "suspended" || a.Why == "offline" && !st.SwitchedAt.IsZero() {
			v.Late = append(v.Late, a)
		}
	}
	return v
}

var errNoServerCA = bad("ce serveur utilise votre propre certificat (tls_cert) : il n'a pas d'autorité interne à remplacer")

func (s *Server) serverCAReplace(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Stolen  bool
		Years   int // 0 : autant que l'actuelle
		Confirm string
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	if !s.tls.internal() {
		return nil, errNoServerCA
	}
	if in.Years == 0 {
		in.Years = caYears(s.tls.authority().cert)
	}
	if !slices.Contains(caChoices, in.Years) {
		return nil, errCAYears
	}
	if err := s.confirm(r, in.Confirm); err != nil {
		return nil, err
	}
	s.caOp.Lock()
	defer s.caOp.Unlock()
	st := s.store.View().serverCA()
	if !in.Stolen && (st.Next != nil || st.Previous != "") {
		return nil, bad("un remplacement est déjà en cours")
	}
	if err := s.prepareCA(in.Stolen, in.Years); err != nil {
		return nil, err
	}
	s.caNextTry = time.Time{}
	if !in.Stolen {
		s.eventBy(r, "warn", "Remplacement de l'autorité interne demandé par %s", s.who(r))
		return nil, nil
	}
	if err := s.switchCA(); err != nil {
		return nil, fmt.Errorf("l'autorité interne n'a pas été remplacée : %w", err)
	}
	s.eventBy(r, "warn", "Autorité interne volée, remplacée en urgence par %s. Serveurs à relier à nouveau : %d", s.who(r), len(s.store.View().Agents))
	return nil, nil
}

// relinkCreate prépare la commande qui relie à nouveau une machine. La même sert pour toutes, pendant relinkTTL.
func (s *Server) relinkCreate(_ http.ResponseWriter, r *http.Request) (any, error) {
	if !s.tls.internal() {
		return nil, errNoServerCA
	}
	tok := newSecret()
	if err := s.store.Update(func(d *DB) error {
		st := d.editServerCA()
		st.Relink = slices.DeleteFunc(st.Relink, func(t Token) bool { return time.Now().After(t.ExpiresAt) })
		st.Relink = append(st.Relink, Token{hashToken(tok), time.Now().UTC().Add(relinkTTL)})
		st.Relink = st.Relink[max(0, len(st.Relink)-50):]
		return nil
	}); err != nil {
		return nil, err
	}
	s.eventBy(r, "info", "Commande pour relier à nouveau les serveurs créée par %s", s.who(r))
	return s.commands(func(string) string { return "relink --token " + tok }, hashToken(tok)), nil
}
