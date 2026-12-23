// Package discover lit le certificat présenté par un service TLS.
package discover

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"strings"
	"time"
)

const timeout = 4 * time.Second

// ErrNoCert : le service parle TLS mais refuse la connexion sans présenter de certificat,
// en général parce qu'il attend un nom précis (SNI).
var ErrNoCert = errors.New("le service refuse la connexion sans présenter de certificat")

func suites() (ids []uint16) {
	for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		ids = append(ids, s.ID)
	}
	return
}

// Leaf renvoie le certificat présenté par addr. Rien n'est vérifié ni échangé :
// il s'agit d'inventorier aussi les certificats expirés et les vieux services.
func Leaf(ctx context.Context, addr, name string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	end, _ := ctx.Deadline()
	conn.SetDeadline(end)
	if _, port, _ := net.SplitHostPort(addr); port == "3389" {
		if err := startRDP(conn); err != nil {
			return nil, err
		}
	}
	var leaf []byte
	err = tls.Client(conn, &tls.Config{ServerName: name, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, CipherSuites: suites(),
		// Appelé avant la fin de la connexion : un service qui exige ensuite un certificat client est quand même lu.
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) > 0 {
				leaf = raw[0]
			}
			return nil
		}}).HandshakeContext(ctx)
	if leaf != nil {
		return leaf, nil
	}
	if err != nil && strings.Contains(err.Error(), "remote error: tls:") {
		return nil, ErrNoCert
	}
	if err == nil {
		err = ErrNoCert
	}
	return nil, err
}

// startRDP demande au Bureau à distance de passer en TLS (MS-RDPBCGR 2.2.1.1).
func startRDP(c net.Conn) error {
	if _, err := c.Write([]byte{3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0}); err != nil {
		return err
	}
	b := make([]byte, 19)
	if _, err := io.ReadFull(c, b); err != nil {
		return err
	}
	if b[0] != 3 || b[5] != 0xd0 || b[11] != 2 {
		return errors.New("le Bureau à distance refuse TLS")
	}
	return nil
}
