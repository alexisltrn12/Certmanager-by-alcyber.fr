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
	"strings"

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
                     FICHIER peut aussi être un dossier, \\serveur\partage\dossier ou sftp://utilisateur@serveur/dossier
                     Avec Docker, utilisez plutôt : install.sh restore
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
	switch os.Args[1] {
	case "restore":
		var o restoreOptions
		fs.StringVar(&o.from, "from", "", "sauvegarde à restaurer (.tar.gz.age)")
		fs.StringVar(&o.to, "to", "", "dossier de données à créer, vide ou inexistant")
		fs.StringVar(&o.keyFile, "key-file", "", "fichier contenant la clé de restauration ; sinon, elle est demandée")
		fs.BoolVar(&o.check, "check", false, "contrôle la sauvegarde sans rien restaurer")
		fs.StringVar(&o.docker, "docker", "", "dossier d'installation Docker à créer (utilisé par install.sh)")
		fs.BoolVar(&o.trial, "trial", false, "avec --docker : prépare un essai isolé")
		fs.Parse(os.Args[2:])
		if err := restore(o); err != nil {
			log.Fatal("Erreur : ", err)
		}
		return
	case "fetch": // utilisé par install.sh : la copie se fait dans un conteneur qui a le réseau, mais pas la clé
		from := fs.String("from", "", "")
		to := fs.String("to", "", "")
		fs.Parse(os.Args[2:])
		if err := server.FetchBackup(context.Background(), os.Stdout, terminal{}, *from, *to); err != nil {
			log.Fatal("Erreur : ", err)
		}
		return
	}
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

type terminal struct{}

func (terminal) Ask(question string, secret bool) (string, error) {
	in := int(os.Stdin.Fd())
	if !term.IsTerminal(in) {
		return "", server.ErrNoTerminal
	}
	fmt.Fprint(os.Stderr, question)
	if secret {
		b, err := term.ReadPassword(in)
		fmt.Fprintln(os.Stderr)
		return string(b), err
	}
	// Octet par octet : une lecture en avance prendrait la réponse à la question suivante.
	var line []byte
	for b := make([]byte, 1); ; {
		n, err := os.Stdin.Read(b)
		if err != nil {
			return "", err
		}
		if n == 1 && b[0] == '\n' {
			return strings.TrimSpace(string(line)), nil
		}
		line = append(line, b[:n]...)
	}
}

type restoreOptions struct {
	from, to, keyFile, docker string
	check, trial              bool
}

func restore(o restoreOptions) error {
	uses := 0
	for _, x := range []bool{o.to != "", o.check, o.docker != ""} {
		if x {
			uses++
		}
	}
	if o.from == "" || uses != 1 {
		return errors.New("indiquez --from FICHIER, avec soit --to DOSSIER, soit --check")
	}
	if st, err := os.Stat(o.from); server.RemoteBackup(o.from) || err == nil && st.IsDir() {
		tmp, err := os.MkdirTemp("", "certmanager-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		p := filepath.Join(tmp, "sauvegarde.age")
		if err := server.FetchBackup(context.Background(), os.Stdout, terminal{}, o.from, p); err != nil {
			return err
		}
		o.from = p
	}
	f, err := os.Open(o.from)
	if err != nil {
		return err
	}
	defer f.Close()
	use := func(key string) error {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		switch {
		case o.check:
			return server.CheckBackup(os.Stdout, f, key)
		case o.docker != "":
			return server.RestoreDocker(os.Stdout, f, key, server.DockerRestore{Dir: o.docker, Compose: "/usr/share/certmanager/compose.yaml", Trial: o.trial})
		}
		to, err := filepath.Abs(o.to)
		if err != nil {
			return err
		}
		return service.KeepOwner(to, func() error { return server.RestoreBackup(os.Stdout, f, key, to) })
	}
	if o.keyFile != "" {
		key, err := os.ReadFile(o.keyFile)
		if err != nil {
			return err
		}
		return use(string(key))
	}
	for try := 1; ; try++ {
		key, err := terminal{}.Ask("Clé de restauration (elle ne s'affiche pas) : ", true)
		if errors.Is(err, server.ErrNoTerminal) {
			b, err := io.ReadAll(io.LimitReader(os.Stdin, 64<<10))
			if err != nil {
				return err
			}
			return use(string(b))
		}
		if err != nil {
			return err
		}
		if err = use(key); err == nil || try == 3 || !server.WrongKey(err) {
			return err
		}
		fmt.Fprintf(os.Stderr, "%v\n", err)
	}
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
