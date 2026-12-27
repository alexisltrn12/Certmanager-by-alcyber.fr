package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"certmanager/internal/agent"
	"certmanager/internal/proto"
	"certmanager/internal/service"
)

const usage = `Usage : certagent <commande>

  enroll      relie cette machine au serveur central (code donné par l'interface)
  relink      relie à nouveau cette machine, après le remplacement de l'autorité du serveur
  move        change l'adresse par laquelle cette machine joint son serveur, après l'avoir essayée
  allow       autorise l'agent à écrire dans d'autres dossiers : certagent allow /opt/web/certs
  install     installe et démarre le service système
  run         exécute l'agent ; --once pour un seul passage
  uninstall   retire le service
  check       vérifie la configuration et la connexion au serveur
  version     affiche la version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	dir := fs.String("dir", agent.DefaultDir(), "dossier de l'agent")
	srv := fs.String("server", "", "adresse du serveur, par exemple https://certs.exemple.fr:8443")
	token := fs.String("token", "", "code d'enrôlement")
	name := fs.String("name", "", "nom affiché (par défaut, le nom de la machine)")
	fp := fs.String("ca-sha256", "", "empreinte de l'autorité du serveur")
	force := fs.Bool("force", false, "remplacer un enrôlement existant")
	once := fs.Bool("once", false, "un seul passage")
	fs.Parse(os.Args[2:])

	err := run(cmd, *dir, *srv, *token, *name, *fp, *force, *once, fs.Args())
	if errors.Is(err, agent.ErrRestart) {
		log.Print(agent.ErrRestart)
		return
	}
	if err != nil {
		log.Fatal("Erreur : ", err)
	}
}

func run(cmd, dir, srv, token, name, fp string, force, once bool, args []string) error {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	svc := service.Service{Name: "certagent", WinName: "CertAgent", Description: "Certmanager - agent",
		Args: []string{"run", "--dir", dir}, PrivateDirs: []string{dir}, LogFile: filepath.Join(dir, "agent.log")}
	switch cmd {
	case "enroll":
		if srv == "" || token == "" {
			return errors.New("--server et --token sont obligatoires")
		}
		return agent.Enroll(dir, srv, token, name, fp, force)
	case "relink":
		if token == "" {
			return errors.New("--token est obligatoire")
		}
		return agent.Relink(dir, token, fp)
	case "move":
		if srv == "" {
			return errors.New("--server est obligatoire")
		}
		return svc.Offline(func() error { return agent.Move(dir, srv) })
	case "allow":
		if len(args) == 0 {
			return errors.New("indiquez au moins un dossier")
		}
		return svc.Offline(func() error { return agent.Allow(dir, args) })
	case "install":
		if _, err := agent.Load(dir); err != nil {
			return err
		}
		return svc.Install()
	case "uninstall":
		return svc.Uninstall()
	case "version":
		fmt.Println(proto.AgentVersion)
		return nil
	case "check":
		c, err := agent.Load(dir)
		if err != nil {
			return err
		}
		return c.Check(context.Background())
	case "run":
		if once {
			c, err := agent.Load(dir)
			if err != nil {
				return err
			}
			return c.Run(context.Background(), true)
		}
		// Remet l'unité systemd à jour (protections ajoutées par une nouvelle version) ; sans effet ailleurs.
		if err := svc.EnsureUnit(); err != nil {
			log.Printf("unité systemd non mise à jour : %v", err)
		}
		return svc.Run(func(ctx context.Context) error {
			if err := agent.Resume(dir, svc.Bin()); err != nil {
				return err
			}
			c, err := agent.Load(dir)
			if err != nil {
				return err
			}
			c.EnableUpdates(svc.Bin())
			return c.Run(ctx, false)
		})
	}
	fmt.Fprint(os.Stderr, usage)
	os.Exit(2)
	return nil
}
