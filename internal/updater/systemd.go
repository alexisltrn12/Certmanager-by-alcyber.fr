//go:build linux

package updater

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"runtime"
	"time"

	"certmanager/internal/signing"
)

const (
	unitName   = "certserver"
	maxArchive = 300 << 20
)

// unit est une installation directe, comme service systemd.
type unit struct {
	Bin    string `json:"bin"`
	Listen string `json:"listen"`

	conf    *Config
	archive []byte // archive vérifiée par prepare, pour y reprendre certupdater
}

func (s *unit) check(ctx context.Context) error {
	_, err := os.Stat(s.Bin)
	return err
}

func (s *unit) version(ctx context.Context) (string, error) { return run(ctx, s.Bin, "version") }

func (s *unit) fresh() string { return s.Bin + ".new" }
func (s *unit) old() string   { return s.Bin + ".old" }

// extract prend un programme dans l'archive d'une version et contrôle sa signature.
func extract(archive []byte, version, name string) ([]byte, error) {
	z, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, errors.New("archive illisible")
	}
	dir := "linux-" + runtime.GOARCH
	read := func(p string) ([]byte, error) {
		f, err := z.Open(path.Join(dir, p))
		if err != nil {
			return nil, fmt.Errorf("%s est absent de l'archive", p)
		}
		defer f.Close()
		return io.ReadAll(io.LimitReader(f, maxArchive))
	}
	b, err := read(name)
	if err != nil {
		return nil, err
	}
	sig, err := read(name + ".sig")
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(b)
	if !signing.Verify(version, name+"-"+dir, hex.EncodeToString(h[:]), string(sig)) {
		return nil, errors.New("signature refusée : ce n'est pas une version officielle")
	}
	return b, nil
}

func writeProgram(dest string, b []byte) error {
	os.Remove(dest)
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	err = errors.Join(err, f.Chmod(0o755), f.Sync()) // le service a un umask strict
	return errors.Join(err, f.Close())
}

func (s *unit) prepare(ctx context.Context, version string) error {
	b, err := s.conf.fetch(ctx, version, "certmanager-linux-"+runtime.GOARCH+".zip", maxArchive)
	if err != nil {
		return err
	}
	bin, err := extract(b, version, "certserver")
	if err != nil {
		return err
	}
	if err := writeProgram(s.fresh(), bin); err != nil {
		return err
	}
	out, err := run(ctx, s.fresh(), "version")
	if err == nil && out != version {
		err = fmt.Errorf("version inattendue : %s", out)
	}
	if err != nil {
		os.Remove(s.fresh())
		return fmt.Errorf("la nouvelle version ne fonctionne pas sur cette machine : %w", err)
	}
	s.archive = b
	return nil
}

func (s *unit) stop(ctx context.Context) error {
	_, err := run(ctx, "systemctl", "stop", unitName)
	return err
}

func (s *unit) activate(context.Context) error {
	// Le lien garde l'ancienne version ; le renommage ne laisse aucun instant sans programme.
	if err := os.Link(s.Bin, s.old()); err != nil {
		return err
	}
	return os.Rename(s.fresh(), s.Bin)
}

func (s *unit) revert(context.Context) error {
	if err := os.Rename(s.old(), s.Bin); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (s *unit) start(ctx context.Context) error {
	run(ctx, "systemctl", "reset-failed", unitName)
	if _, err := run(ctx, "systemctl", "start", unitName); err != nil {
		return err
	}
	cli := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // sur la machine elle-même, pour savoir s'il répond
	var first time.Time
	for end := time.Now().Add(startWait); time.Now().Before(end); time.Sleep(time.Second) {
		resp, err := cli.Get(s.url())
		if n, _ := run(ctx, "systemctl", "show", "--property", "NRestarts", "--value", unitName); n != "" && n != "0" { // remis à zéro par « start »
			return s.withLogs(ctx, errors.New("elle s'arrête après son démarrage"))
		}
		if err != nil {
			first = time.Time{}
			continue
		}
		resp.Body.Close()
		if first.IsZero() {
			first = time.Now()
		}
		if time.Since(first) >= settle {
			return nil
		}
	}
	return s.withLogs(ctx, errors.New("l'interface ne répond pas"))
}

func (s *unit) withLogs(ctx context.Context, err error) error {
	out, _ := run(ctx, "journalctl", "-u", unitName, "_COMM="+unitName, "-n", "1", "--no-pager", "-o", "cat")
	if out == "" {
		return err
	}
	return fmt.Errorf("%w\n%s", err, out)
}

func (s *unit) url() string {
	host, port, err := net.SplitHostPort(s.Listen)
	if ip := net.ParseIP(host); err != nil || host == "" || ip != nil && ip.IsUnspecified() {
		host = "127.0.0.1"
	}
	return "https://" + net.JoinHostPort(host, port) + "/"
}

func (s *unit) forget(context.Context) {
	os.Remove(s.old())
	os.Remove(s.fresh())
}

func (s *unit) self(_ context.Context, dest string) error {
	b, err := extract(s.archive, s.conf.preparing, "certupdater")
	s.archive = nil
	if err != nil {
		return err
	}
	return writeProgram(dest, b)
}
