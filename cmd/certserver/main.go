//go:build linux

// Le serveur ne fonctionne que sous Linux ; l'agent existe aussi pour Windows.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"

	"certmanager/internal/proto"
	"certmanager/internal/server"
	"certmanager/internal/service"

	"golang.org/x/term"
)

const defaultConfig = "/etc/certmanager/server.json"

const usage = `Usage : certserver <commande> [--config server.json]

  run              démarre le serveur
  check-config     vérifie la configuration
  reset-password   crée un nouveau mot de passe administrateur
  reset-totp       désactive la double authentification du compte administrateur
  restore          restaure une sauvegarde automatique, ou la contrôle sans rien écrire :
                     certserver restore --from FICHIER --to DOSSIER_DE_DONNÉES
                     certserver restore --from FICHIER --check
  install          installe et démarre le service système
  uninstall        retire le service (les données restent)
  version          affiche la version
`

func main() {
	log.SetFlags(log.LstdFlags)
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfig, "fichier de configuration")
	var from, to, keyFile *string
	var check *bool
	if os.Args[1] == "restore" {
		from = fs.String("from", "", "sauvegarde à restaurer (.tar.gz.age)")
		to = fs.String("to", "", "dossier de données à créer, vide ou inexistant")
		keyFile = fs.String("key-file", "", "fichier contenant la clé de restauration ; sinon, elle est demandée")
		check = fs.Bool("check", false, "contrôle la sauvegarde sans rien restaurer")
	}
	fs.Parse(os.Args[2:])
	if from != nil {
		if err := restore(*from, *to, *keyFile, *check); err != nil {
			log.Fatal("Erreur : ", err)
		}
		return
	}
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

func restore(from, to, keyFile string, check bool) error {
	if from == "" || (to == "") == !check {
		return errors.New("indiquez --from FICHIER, avec soit --to DOSSIER, soit --check")
	}
	f, err := os.Open(from)
	if err != nil {
		return err
	}
	defer f.Close()
	var key []byte
	switch in := int(os.Stdin.Fd()); {
	case keyFile != "":
		key, err = os.ReadFile(keyFile)
	case term.IsTerminal(in):
		fmt.Fprint(os.Stderr, "Clé de restauration (elle ne s'affiche pas) : ")
		key, err = term.ReadPassword(in)
		fmt.Fprintln(os.Stderr)
	default:
		key, err = io.ReadAll(io.LimitReader(os.Stdin, 64<<10))
	}
	if err != nil {
		return err
	}
	if check {
		return server.CheckBackup(os.Stdout, f, string(key))
	}
	if to, err = filepath.Abs(to); err != nil {
		return err
	}
	return service.KeepOwner(to, func() error { return server.RestoreBackup(os.Stdout, f, string(key), to) })
}

func run(cmd, cfgPath string) error {
	if cmd == "version" {
		fmt.Println(proto.AgentVersion)
		return nil
	}
	svc := service.Service{Name: "certserver", Description: "Certmanager - serveur central"}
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
		if abs != defaultConfig {
			return fmt.Errorf("placez d'abord la configuration dans %s", defaultConfig)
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
