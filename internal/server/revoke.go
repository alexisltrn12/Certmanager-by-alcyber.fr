package server

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"time"

	"certmanager/internal/pki"

	"golang.org/x/crypto/acme"
)

// revoker est une source qui sait annuler un certificat. Une autorité interne sans liste de révocation ne le peut pas :
// personne n'en serait prévenu.
type revoker interface {
	Revoke(ctx context.Context, leaf *x509.Certificate, key crypto.Signer, reason acme.CRLReasonCode) error
}

func (a *acmeIssuer) Revoke(ctx context.Context, leaf *x509.Certificate, key crypto.Signer, reason acme.CRLReasonCode) error {
	cli, err := a.client(ctx)
	if err != nil {
		return err
	}
	// Signée par la clé du certificat, la demande prouve la fuite : l'autorité refusera ensuite cette clé partout.
	if reason != acme.CRLReasonKeyCompromise {
		key = nil
	}
	err = cli.RevokeCert(ctx, key, leaf.Raw, reason)
	var e *acme.Error
	if errors.As(err, &e) && e.ProblemType == "urn:ietf:params:acme:error:alreadyRevoked" {
		return nil
	}
	return err
}

func (v *Version) revoked() bool { return !v.RevokedAt.IsZero() }

func (s *Server) canRevoke(c *Certificate) bool {
	_, ok := s.issuer(c.Issuer).(revoker)
	return ok && c.Source == "issuer" && c.Current() != nil
}

var revokeReasons = map[string]acme.CRLReasonCode{
	"stolen":   acme.CRLReasonKeyCompromise,
	"replaced": acme.CRLReasonSuperseded,
	"unused":   acme.CRLReasonCessationOfOperation,
}

// certRevoke annule toutes les versions encore valables : on ne sait pas toujours laquelle a fui.
func (s *Server) certRevoke(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Reason, Confirm string
		Replace         bool
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	id := r.PathValue("id")
	c := s.store.View().Certificates[id]
	if c == nil {
		return nil, errNotFound
	}
	reason, ok := revokeReasons[in.Reason]
	if !ok {
		return nil, bad("choisissez la raison de la révocation")
	}
	if !s.canRevoke(c) {
		return nil, bad("ce certificat ne peut pas être révoqué ici : adressez-vous à l'autorité qui l'a délivré")
	}
	if err := s.confirm(r, in.Confirm); err != nil {
		return nil, err
	}
	// Un renouvellement en cours ajouterait une version pendant qu'on annule les autres.
	if _, busy := s.inflight.LoadOrStore(id, true); busy {
		return nil, bad("une demande est déjà en cours")
	}
	n, err := s.revoke(r, id, reason, in.Replace)
	s.inflight.Delete(id)
	if n > 0 {
		s.eventBy(r, "warn", "Certificat %s révoqué par %s (%d version(s))", c.Name, s.who(r), n)
		if in.Replace {
			s.startIssue(id)
		}
	}
	if err != nil {
		s.eventBy(r, "error", "Échec de la révocation de %s : %v", c.Name, err)
		return nil, bad("La révocation n'est pas complète : %v", err)
	}
	return map[string]int{"revoked": n}, nil
}

func (s *Server) revoke(r *http.Request, id string, reason acme.CRLReasonCode, replace bool) (int, error) {
	// La demande continue si la page est fermée : une révocation à moitié faite serait pire.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 50*time.Second)
	defer cancel()
	c := s.store.View().Certificates[id] // relu une fois la place prise
	if c == nil {
		return 0, errNotFound
	}
	is, ok := s.issuer(c.Issuer).(revoker)
	if !ok {
		return 0, fmt.Errorf("la source %q n'existe plus", c.Issuer)
	}
	done := map[string]bool{}
	var errs []error
	for i := len(c.Versions) - 1; i >= 0; i-- {
		v := &c.Versions[i]
		if v.revoked() || time.Now().After(v.NotAfter) {
			continue
		}
		if err := s.revokeVersion(ctx, is, v, reason); err != nil {
			errs = append(errs, err)
		} else {
			done[v.ID] = true
		}
	}
	if len(done) == 0 && len(errs) == 0 {
		return 0, errors.New("aucune version encore valable à révoquer")
	}
	if len(done) == 0 {
		return 0, errors.Join(errs...)
	}
	err := s.store.Update(func(d *DB) error {
		x := d.Certificates[id]
		if x == nil {
			return errNotFound
		}
		for i := range x.Versions {
			if done[x.Versions[i].ID] {
				x.Versions[i].RevokedAt = time.Now().UTC()
			}
		}
		x.AutoRenew, x.Replace = x.AutoRenew && replace, replace
		x.LastError, x.Failures, x.NextTry = "", 0, time.Time{}
		return nil
	})
	return len(done), errors.Join(append(errs, err)...)
}

func (s *Server) revokeVersion(ctx context.Context, is revoker, v *Version, reason acme.CRLReasonCode) error {
	list, err := pki.ParseCerts([]byte(v.LeafPEM))
	if err != nil {
		return err
	}
	p, err := s.store.Unseal(v.KeyEnc, "key:"+v.ID)
	if err != nil {
		return err
	}
	key, err := pki.ParseKey([]byte(p))
	if err != nil {
		return err
	}
	return is.Revoke(ctx, list[0], key, reason)
}
