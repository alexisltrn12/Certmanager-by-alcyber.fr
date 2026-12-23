package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"

	"certmanager/internal/server"
	"certmanager/internal/service"
)

func defaultConfig() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("ProgramData"), "CertManager", "server.json")
	}
	return "/etc/certmanager/server.json"
}

const usage = `Usage : certserver <commande> [--config server.json]

  run              démarre le serveur
  check-config     vérifie la configuration
  reset-password   crée un nouveau mot de passe administrateur
  reset-totp       désactive la double authentification du compte administrateur
  install          installe et démarre le service système
  uninstall        retire le service (les données restent)
`

func main() {
	log.SetFlags(log.LstdFlags)
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfig(), "fichier de configuration")
	fs.Parse(os.Args[2:])
	if err := run(os.Args[1], *cfgPath); err != nil {
		log.Fatal("Erreur : ", err)
	}
}

func dedicated(dir string) error {
	list, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, "master.key")); len(list) > 0 && err != nil {
		return fmt.Errorf("data_dir (%s) contient d'autres fichiers : choisissez un dossier vide", dir)
	}
	return nil
}

func run(cmd, cfgPath string) error {
	svc := service.Service{Name: "certserver", WinName: "CertServer", Description: "Certmanager - serveur central"}
	if cmd == "uninstall" {
		return svc.Uninstall()
	}
	abs, err := filepath.Abs(cfgPath)
	if err != nil {
		return err
	}
	cfg, err := server.LoadConfig(abs)
	if err != nil {
		return err
	}
	switch cmd {
	case "check-config":
		fmt.Println("Configuration valide.")
		return nil
	case "reset-password", "reset-totp":
		// Le serveur garde sa base en mémoire : il est arrêté le temps de la modifier.
		return svc.Offline(cfg.DataDir, func() error {
			s, err := server.New(cfg)
			if err != nil {
				return err
			}
			defer s.Close()
			if cmd == "reset-totp" {
				if err := s.ResetTOTP(); err != nil {
					return err
				}
				fmt.Println("Double authentification désactivée. Le mot de passe seul suffit pour se connecter.")
				return nil
			}
			if err := s.ResetPassword(); err != nil {
				return err
			}
			if s.TOTPActive() {
				fmt.Println("La double authentification reste active. Si vous avez aussi perdu votre application et vos codes de secours, lancez : certserver reset-totp")
			}
			return nil
		})
	case "install":
		// L'installation change les droits de ces dossiers : ils doivent être dédiés.
		if abs != defaultConfig() {
			return fmt.Errorf("placez d'abord la configuration dans %s", defaultConfig())
		}
		if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
			return err
		}
		if err := dedicated(cfg.DataDir); err != nil {
			return err
		}
		svc.Args = []string{"run", "--config", abs}
		svc.User = "certmanager"
		svc.PrivateDirs = []string{cfg.DataDir, filepath.Dir(abs)}
		return svc.Install()
	case "run":
		svc.LogFile = filepath.Join(cfg.DataDir, "certserver.log")
		return svc.Run(func(ctx context.Context) error {
			s, err := server.New(cfg)
			if err != nil {
				return err
			}
			return s.Run(ctx)
		})
	}
	fmt.Fprint(os.Stderr, usage)
	os.Exit(2)
	return nil
}
