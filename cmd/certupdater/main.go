//go:build linux

// certupdater installe, à la demande de l'interface, les nouvelles versions du serveur central. Voir internal/updater.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"

	"certmanager/internal/proto"
	"certmanager/internal/updater"
)

const usage = `Usage : certupdater <commande>

  install [--container NOM]  installe et démarre le service, sur la machine du serveur Certmanager
  rollback --yes             revient à la version d'avant la dernière mise à jour (7 jours au plus),
                             avec ses données : ce qui a changé depuis est perdu
  uninstall                  retire le service ; Certmanager n'est pas touché
  version                    affiche la version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	container := fs.String("container", "", "conteneur Docker de Certmanager, s'il y en a plusieurs")
	yes := fs.Bool("yes", false, "confirme le retour à l'ancienne version")
	fs.Parse(os.Args[2:])
	err := run(os.Args[1], *container, *yes)
	if errors.Is(err, updater.ErrRestart) { // rien d'anormal : systemd relance le service
		log.Print("Nouvelle version de certupdater en place, redémarrage")
		return
	}
	if err != nil {
		log.Fatal("Erreur : ", err)
	}
}

func run(cmd, container string, yes bool) error {
	svc := updater.Service()
	switch cmd {
	case "version":
		fmt.Println(proto.AgentVersion)
		return nil
	case "install":
		return updater.Install(context.Background(), container)
	case "uninstall":
		return updater.Uninstall()
	case "rollback":
		if !yes {
			return errors.New("ce qui a changé dans Certmanager depuis la mise à jour sera perdu ; ajoutez --yes pour confirmer")
		}
		u, err := updater.Load()
		if err != nil {
			return err
		}
		return svc.Offline(u.Dir(), func() error {
			if u, err = updater.Load(); err != nil { // relu une fois le service arrêté
				return err
			}
			if err := u.GoBack(context.Background()); err != nil {
				return err
			}
			fmt.Println("L'ancienne version est de nouveau en service.")
			return nil
		})
	case "run":
		return svc.Run(func(ctx context.Context) error {
			u, err := updater.Load()
			if err != nil {
				return err
			}
			return u.Run(ctx)
		})
	}
	fmt.Fprint(os.Stderr, usage)
	os.Exit(2)
	return nil
}
