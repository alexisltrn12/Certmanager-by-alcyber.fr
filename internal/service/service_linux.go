package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"os/user"
	"strings"
	"syscall"
)

// Bin est le programme lancé par le service.
func (s Service) Bin() string { return "/usr/local/bin/" + s.Name }

func (s Service) unitPath() string { return "/etc/systemd/system/" + s.Name + ".service" }

func (s Service) unit(bin string) string {
	var args strings.Builder
	for _, a := range s.Args {
		fmt.Fprintf(&args, " %q", strings.ReplaceAll(a, "%", "%%"))
	}
	extra := ""
	if s.User != "" {
		extra = fmt.Sprintf("User=%s\nAmbientCapabilities=CAP_NET_BIND_SERVICE\nNoNewPrivileges=true\nProtectSystem=full\nPrivateTmp=true\nReadWritePaths=%s\n", s.User, strings.Join(s.PrivateDirs, " "))
	}
	return fmt.Sprintf(`[Unit]
Description=%s
Wants=network-online.target
After=network-online.target

[Service]
ExecStart=%s%s
Restart=always
RestartSec=10
UMask=0077
%s
[Install]
WantedBy=multi-user.target
`, s.Description, bin, args.String(), extra)
}

func (s Service) Install() error {
	if os.Geteuid() != 0 {
		return errors.New("lancez cette commande avec sudo")
	}
	bin := s.Bin()
	if err := copySelf(bin); err != nil {
		return err
	}
	for _, d := range s.PrivateDirs {
		if err := ProtectDir(d); err != nil {
			return err
		}
	}
	if s.User != "" {
		if _, err := user.Lookup(s.User); err != nil {
			if err := command("useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", s.User); err != nil {
				return err
			}
		}
		for _, d := range s.PrivateDirs {
			if err := command("chown", "-R", s.User+":", d); err != nil {
				return err
			}
		}
	}
	if err := os.WriteFile(s.unitPath(), []byte(s.unit(bin)), 0o644); err != nil {
		return err
	}
	if err := command("systemctl", "daemon-reload"); err != nil {
		return err
	}
	if err := command("systemctl", "enable", s.Name); err != nil {
		return err
	}
	if err := command("systemctl", "restart", s.Name); err != nil {
		return err
	}
	fmt.Printf("Service %s installé et démarré. Journal : journalctl -u %s -f\n", s.Name, s.Name)
	return nil
}

func (s Service) Uninstall() error {
	if err := command("systemctl", "disable", "--now", s.Name); err != nil {
		return err
	}
	if err := os.Remove(s.unitPath()); err != nil {
		return err
	}
	fmt.Printf("Service %s retiré.\n", s.Name)
	return command("systemctl", "daemon-reload")
}

// Offline arrête le service le temps de fn, puis le relance. Les fichiers créés par root
// dans dir sont rendus au propriétaire du dossier, sinon le service ne pourrait plus les lire.
func (s Service) Offline(dir string, fn func() error) (err error) {
	root := os.Geteuid() == 0
	if command("systemctl", "is-active", "--quiet", s.Name) == nil {
		if !root {
			return errors.New("lancez cette commande avec sudo")
		}
		if err := command("systemctl", "stop", s.Name); err != nil {
			return err
		}
		defer func() { err = errors.Join(err, command("systemctl", "start", s.Name)) }()
	}
	return KeepOwner(dir, fn)
}

// KeepOwner rend au propriétaire de dir les fichiers que fn y crée, quand la commande est lancée par root.
func KeepOwner(dir string, fn func() error) (err error) {
	if st, e := os.Stat(dir); e == nil && os.Geteuid() == 0 {
		if u, ok := st.Sys().(*syscall.Stat_t); ok {
			defer func() {
				err = errors.Join(err, command("chown", "-R", fmt.Sprintf("%d:%d", u.Uid, u.Gid), dir))
			}()
		}
	}
	return fn()
}

func (s Service) Run(fn func(context.Context) error) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return fn(ctx)
}

func ProtectDir(dir string) error { return os.Chmod(dir, 0o700) }
