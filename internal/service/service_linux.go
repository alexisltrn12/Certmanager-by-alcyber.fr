package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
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
	// Protections systemd compatibles avec le rôle du service : il écrit des fichiers un peu partout,
	// lance des actions (docker, systemctl, scripts), entre dans des conteneurs et se met à jour lui-même.
	// On durcit donc ce qui ne gêne aucun de ces besoins (pas de ProtectSystem ni de ReadWritePaths, qui
	// casseraient les dossiers ajoutés par « certagent allow », l'accès à Docker et la mise à jour).
	return fmt.Sprintf(`[Unit]
Description=%s
Wants=network-online.target
After=network-online.target

[Service]
ExecStart=%s%s
Restart=always
RestartSec=10
UMask=0077
NoNewPrivileges=true
RestrictSUIDSGID=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
RestrictRealtime=true
LockPersonality=true

[Install]
WantedBy=multi-user.target
`, s.Description, bin, args.String())
}

// EnsureUnit remet le fichier d'unité à jour s'il a changé (par exemple pour ajouter des protections
// après une mise à jour), sans rien faire si le service n'est pas géré par systemd ou est déjà à jour.
// Les nouvelles protections s'appliquent au redémarrage suivant.
func (s Service) EnsureUnit() error {
	if os.Geteuid() != 0 {
		return nil
	}
	want := s.unit(s.Bin())
	cur, err := os.ReadFile(s.unitPath())
	if err != nil || string(cur) == want {
		return nil
	}
	if err := os.WriteFile(s.unitPath(), []byte(want), 0o644); err != nil {
		return err
	}
	return command("systemctl", "daemon-reload")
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

// Offline arrête le service le temps de fn, puis le relance.
func (s Service) Offline(fn func() error) (err error) {
	if command("systemctl", "is-active", "--quiet", s.Name) == nil {
		if os.Geteuid() != 0 {
			return errors.New("lancez cette commande avec sudo")
		}
		if err := command("systemctl", "stop", s.Name); err != nil {
			return err
		}
		defer func() { err = errors.Join(err, command("systemctl", "start", s.Name)) }()
	}
	return fn()
}

func (s Service) Run(fn func(context.Context) error) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return fn(ctx)
}

func ProtectDir(dir string) error { return os.Chmod(dir, 0o700) }
