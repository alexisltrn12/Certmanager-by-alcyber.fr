package server

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// LDAPSettings relie l'interface à un annuaire. Seuls les membres d'un de ses trois groupes peuvent entrer.
type LDAPSettings struct {
	Kind     string `json:"kind"` // ad | ldap
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Security string `json:"security"` // ldaps | starttls | none
	BaseDN   string `json:"baseDn"`
	BindUser string `json:"bindUser"`
	PassEnc  string `json:"passEnc"`
	GroupDN  string `json:"groupDn"` // administrateurs ; avant la 1.14, seul groupe possible
	CA       string `json:"ca"`

	OperatorDN string `json:"operatorDn,omitempty"`
	ReaderDN   string `json:"readerDn,omitempty"`
}

const (
	ldapLabel   = "ldap"
	ldapTimeout = 10 * time.Second
	// Règle d'Active Directory qui suit les groupes imbriqués.
	adInChain = "1.2.840.113556.1.4.1941"
)

// errRefused couvre tous les refus : le détail aiderait à deviner les comptes.
var errRefused = httpError{403, "identifiant ou mot de passe incorrect, ou compte non autorisé"}

func (l *LDAPSettings) connect(pass string) (*ldap.Conn, error) {
	tc, err := tlsConfig(l.Host, l.CA)
	if err != nil {
		return nil, err
	}
	scheme := "ldap"
	if l.Security == "ldaps" {
		scheme = "ldaps"
	}
	c, err := ldap.DialURL(scheme+"://"+net.JoinHostPort(l.Host, fmt.Sprint(l.Port)),
		ldap.DialWithDialer(&net.Dialer{Timeout: ldapTimeout}), ldap.DialWithTLSConfig(tc))
	if err != nil {
		return nil, fmt.Errorf("annuaire injoignable : %w", tlsHint(err))
	}
	c.SetTimeout(ldapTimeout)
	if l.Security == "starttls" {
		if err := c.StartTLS(tc); err != nil {
			c.Close()
			return nil, fmt.Errorf("STARTTLS refusé par l'annuaire : %w", tlsHint(err))
		}
	}
	if l.BindUser == "" {
		err = c.UnauthenticatedBind("")
	} else {
		err = c.Bind(l.BindUser, pass)
	}
	if err != nil {
		c.Close()
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			return nil, errors.New("le compte de lecture est refusé par l'annuaire : vérifiez son nom et son mot de passe")
		}
		if ldap.IsErrorWithCode(err, ldap.LDAPResultStrongAuthRequired) {
			return nil, errors.New("l'annuaire exige une connexion chiffrée : choisissez LDAPS ou STARTTLS")
		}
		return nil, fmt.Errorf("connexion à l'annuaire refusée : %w", err)
	}
	return c, nil
}

func search(c *ldap.Conn, base string, scope int, filter string, attrs ...string) ([]*ldap.Entry, error) {
	r, err := c.Search(ldap.NewSearchRequest(base, scope, ldap.NeverDerefAliases, 2, int(ldapTimeout.Seconds()), false, filter, attrs, nil))
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) && r != nil {
			return r.Entries, nil // déjà plus d'un résultat : l'appelant refuse
		}
		return nil, err
	}
	return r.Entries, nil
}

// findGroup accepte un nom simple ou un DN complet et renvoie le DN.
func (l *LDAPSettings) findGroup(c *ldap.Conn, name string) (string, error) {
	var es []*ldap.Entry
	var err error
	if _, e := ldap.ParseDN(name); e == nil && strings.Contains(name, "=") {
		es, err = search(c, name, ldap.ScopeBaseObject, "(objectClass=*)", "cn")
	} else {
		n := ldap.EscapeFilter(name)
		f := "(&(|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)(objectClass=posixGroup))(cn=" + n + "))"
		if l.Kind == "ad" {
			f = "(&(objectCategory=group)(|(cn=" + n + ")(sAMAccountName=" + n + ")))"
		}
		es, err = search(c, l.BaseDN, ldap.ScopeWholeSubtree, f, "cn")
	}
	if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		return "", bad("la base de recherche ou le groupe n'existe pas dans l'annuaire")
	}
	if err != nil {
		return "", fmt.Errorf("recherche du groupe impossible : %w", err)
	}
	if len(es) == 0 {
		return "", bad("groupe %q introuvable sous %s", name, l.BaseDN)
	}
	if len(es) > 1 {
		return "", bad("plusieurs groupes portent le nom %q : indiquez son DN complet", name)
	}
	return es[0].DN, nil
}

// ldapUser est un compte autorisé. id ne change pas si le compte est renommé, et ne resservira
// pas à un autre compte créé plus tard sous le même nom.
type ldapUser struct {
	id, dn, name string
	role         role
}

// lookup cherche le compte et déduit son rôle de ses groupes, sans vérifier de mot de passe.
func (l *LDAPSettings) lookup(c *ldap.Conn, login string) (ldapUser, error) {
	none := ldapUser{}
	login = strings.TrimSpace(login)
	if l.Kind == "ad" {
		if i := strings.LastIndex(login, `\`); i >= 0 {
			login = login[i+1:] // DOMAINE\nom
		}
	}
	if login == "" || len(login) > 256 {
		return none, errRefused
	}
	n, attr, idAttr := ldap.EscapeFilter(login), "uid", "entryUUID"
	f := "(&(|(objectClass=person)(objectClass=posixAccount))(uid=" + n + "))"
	if l.Kind == "ad" {
		attr, idAttr = "sAMAccountName", "objectGUID"
		f = "(&(objectCategory=person)(objectClass=user)(|(sAMAccountName=" + n + ")(userPrincipalName=" + n + ")))"
	}
	es, err := search(c, l.BaseDN, ldap.ScopeWholeSubtree, f, attr, idAttr, "userAccountControl")
	if err != nil {
		return none, fmt.Errorf("recherche dans l'annuaire impossible : %w", err)
	}
	if len(es) != 1 || es[0].DN == "" {
		return none, errRefused
	}
	// Compte désactivé dans Active Directory. L'attribut peut être caché au compte de lecture.
	if v, err := strconv.Atoi(es[0].GetAttributeValue("userAccountControl")); err == nil && l.Kind == "ad" && v&2 != 0 {
		return none, errRefused
	}
	u := ldapUser{dn: es[0].DN, name: es[0].GetAttributeValue(attr)}
	if u.name == "" {
		u.name = login
	}
	if raw := es[0].GetRawAttributeValue(idAttr); len(raw) > 0 {
		u.id = hex.EncodeToString(raw)
	} else {
		u.id = hashToken(strings.ToLower(u.dn)) // annuaire sans identifiant stable
	}
	// Le rôle le plus fort l'emporte.
	for _, g := range []struct {
		dn   string
		role role
	}{{l.GroupDN, roleAdmin}, {l.OperatorDN, roleOperator}, {l.ReaderDN, roleReader}} {
		if g.dn == "" {
			continue
		}
		in, err := l.member(c, u, g.dn)
		if err != nil {
			return none, fmt.Errorf("lecture du groupe impossible : %w", err)
		}
		if in {
			u.role = g.role
			return u, nil
		}
	}
	return none, errRefused
}

func (l *LDAPSettings) member(c *ldap.Conn, u ldapUser, group string) (bool, error) {
	dn := ldap.EscapeFilter(u.dn)
	base, f := group, "(|(member="+dn+")(uniqueMember="+dn+")(memberUid="+ldap.EscapeFilter(u.name)+"))"
	if l.Kind == "ad" {
		base, f = u.dn, "(memberOf:"+adInChain+":="+ldap.EscapeFilter(group)+")"
	}
	es, err := search(c, base, ldap.ScopeBaseObject, f, "cn")
	if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		return false, nil // groupe supprimé : les membres des autres groupes gardent leur accès
	}
	return len(es) == 1, err
}

// verify contrôle l'appartenance à un groupe, puis le mot de passe.
// allowed est consulté avec le DN avant d'essayer le mot de passe.
func (l *LDAPSettings) verify(bindPass, login, pass string, allowed func(dn string) bool) (ldapUser, error) {
	// Un mot de passe vide serait une connexion anonyme, acceptée par beaucoup d'annuaires.
	if pass == "" {
		return ldapUser{}, errRefused
	}
	c, err := l.connect(bindPass)
	if err != nil {
		return ldapUser{}, err
	}
	defer c.Close()
	u, err := l.lookup(c, login)
	if err != nil {
		return ldapUser{}, err
	}
	if !allowed(u.dn) {
		return ldapUser{}, errRefused // même réponse que les autres refus : ne révèle pas que le compte existe
	}
	if err := c.Bind(u.dn, pass); err != nil {
		var le *ldap.Error
		if errors.As(err, &le) && le.ResultCode != ldap.ErrorNetwork {
			return ldapUser{}, errRefused // mot de passe faux, expiré, compte désactivé ou verrouillé
		}
		return ldapUser{}, fmt.Errorf("annuaire injoignable : %w", err)
	}
	return u, nil
}

// ldapPass déchiffre le mot de passe du compte de lecture.
func (s *Server) ldapPass(l *LDAPSettings) (string, error) {
	if l.PassEnc == "" {
		return "", nil
	}
	return s.store.Unseal(l.PassEnc, ldapLabel)
}

func (s *Server) ldapVerify(login, pass string) (ldapUser, error) {
	l := s.store.View().LDAP
	if l == nil {
		return ldapUser{}, errRefused
	}
	bp, err := s.ldapPass(l)
	if err != nil {
		return ldapUser{}, err
	}
	// Les essais sont aussi comptés par compte : sinon, en changeant d'adresse IP, n'importe qui pourrait
	// continuer à deviner un mot de passe, ou faire verrouiller le compte par l'annuaire.
	key := ""
	u, err := l.verify(bp, login, pass, func(dn string) bool {
		key = "ldap:" + strings.ToLower(dn)
		if s.auth.allowed(key) {
			return true
		}
		s.event("warn", "Trop d'essais pour le compte %s : connexion par annuaire suspendue 15 minutes au plus", dn)
		key = ""
		return false
	})
	if key != "" && err == nil {
		s.auth.forgive(key)
	} else if key != "" && !errors.Is(err, errRefused) {
		s.auth.refund(key)
	}
	return u, err
}

// ---- Réglage dans l'interface ----

type ldapView struct {
	Kind     string `json:"kind"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Security string `json:"security"`
	BaseDN   string `json:"baseDn"`
	BindUser string `json:"bindUser"`
	GroupDN  string `json:"groupDn"`
	CA       string `json:"ca"`

	OperatorDN string `json:"operatorDn"`
	ReaderDN   string `json:"readerDn"`
}

func (s *Server) ldapView() *ldapView {
	l := s.store.View().LDAP
	if l == nil {
		return nil
	}
	return &ldapView{l.Kind, l.Host, l.Port, l.Security, l.BaseDN, l.BindUser, l.GroupDN, l.CA, l.OperatorDN, l.ReaderDN}
}

// ldapSave n'enregistre le réglage qu'après une connexion réussie et la lecture du groupe.
func (s *Server) ldapSave(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Kind, Host, Security, BaseDN, BindUser, BindPassword, Group, OperatorGroup, ReaderGroup, CA, Confirm string
		Port                                                                                                 int
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	l := &LDAPSettings{Kind: in.Kind, Host: strings.TrimSpace(in.Host), Port: in.Port, Security: in.Security,
		BaseDN: strings.TrimSpace(in.BaseDN), BindUser: strings.TrimSpace(in.BindUser)}
	if l.Kind != "ad" && l.Kind != "ldap" {
		return nil, bad("choisissez un type d'annuaire")
	}
	if !validHost(l.Host) {
		return nil, bad("indiquez le nom du serveur d'annuaire, sans « ldap:// » ni port")
	}
	if l.Port < 1 || l.Port > 65535 {
		return nil, bad("le port doit être compris entre 1 et 65535")
	}
	if l.Security != "ldaps" && l.Security != "starttls" && l.Security != "none" {
		return nil, bad("choisissez un type de chiffrement")
	}
	if _, err := ldap.ParseDN(l.BaseDN); err != nil || l.BaseDN == "" {
		return nil, bad("la base de recherche s'écrit comme DC=exemple,DC=fr")
	}
	if l.BindUser == "" && l.Kind == "ad" {
		return nil, bad("Active Directory demande un compte de lecture")
	}
	in.Group = strings.TrimSpace(in.Group)
	if in.Group == "" {
		return nil, bad("indiquez le groupe des administrateurs")
	}
	var err error
	if l.CA, err = cleanCA(in.CA); err != nil {
		return nil, err
	}
	// Ce réglage décide qui administre Certmanager : une session laissée ouverte ne suffit pas.
	if err := s.confirm(r, in.Confirm); err != nil {
		return nil, err
	}
	pass := in.BindPassword
	if l.BindUser != "" {
		if pass == "" {
			old := s.store.View().LDAP
			if old == nil || old.PassEnc == "" || old.Host != l.Host || old.Port != l.Port || old.BindUser != l.BindUser || old.Security != l.Security || old.CA != l.CA {
				return nil, bad("saisissez le mot de passe du compte de lecture")
			}
			if pass, err = s.store.Unseal(old.PassEnc, ldapLabel); err != nil {
				return nil, err
			}
		}
		l.PassEnc = s.store.Seal(pass, ldapLabel)
	}
	c, err := l.connect(pass)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if l.GroupDN, err = l.findGroup(c, in.Group); err != nil {
		return nil, err
	}
	seen := []string{strings.ToLower(l.GroupDN)}
	for _, g := range []struct {
		name string
		dn   *string
	}{{in.OperatorGroup, &l.OperatorDN}, {in.ReaderGroup, &l.ReaderDN}} {
		if g.name = strings.TrimSpace(g.name); g.name == "" {
			continue
		}
		if *g.dn, err = l.findGroup(c, g.name); err != nil {
			return nil, err
		}
		if slices.Contains(seen, strings.ToLower(*g.dn)) {
			return nil, bad("choisissez un groupe différent pour chaque rôle")
		}
		seen = append(seen, strings.ToLower(*g.dn))
	}
	who := s.who(r)
	if err := s.store.Update(func(d *DB) error { d.LDAP = l; return nil }); err != nil {
		return nil, err
	}
	s.dropLDAPSessions()
	s.event("warn", "Annuaire %s relié par %s. Administrateurs : %s. Opérateurs : %s. Lecture seule : %s", l.Host, who,
		l.GroupDN, orNone(l.OperatorDN), orNone(l.ReaderDN))
	return nil, nil
}

func orNone(s string) string {
	if s == "" {
		return "aucun groupe"
	}
	return s
}

func (s *Server) ldapDelete(_ http.ResponseWriter, r *http.Request) (any, error) {
	who := s.who(r)
	if err := s.store.Update(func(d *DB) error { d.LDAP = nil; return nil }); err != nil {
		return nil, err
	}
	s.dropLDAPSessions()
	s.event("warn", "Connexion par annuaire désactivée par %s", who)
	// Plus rien ne dirait si leurs propriétaires sont encore administrateurs.
	for _, k := range s.store.View().APIKeys {
		if k.Account != "" {
			s.dropOwnerKeys(k.Account, k.Login)
		}
	}
	return nil, nil
}
