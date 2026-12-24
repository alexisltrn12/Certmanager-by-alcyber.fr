package service

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// Bin est le programme lancé par le service.
func (s Service) Bin() string {
	return filepath.Join(os.Getenv("ProgramFiles"), "Certmanager", s.Name+".exe")
}

func (s Service) Install() error {
	bin := s.Bin()
	exists := command("sc.exe", "query", s.WinName) == nil
	if exists {
		stopService(s.WinName)
	}
	if err := copySelf(bin); err != nil {
		return fmt.Errorf("%w (lancez PowerShell en administrateur)", err)
	}
	for _, d := range s.PrivateDirs {
		if err := ProtectDir(d); err != nil {
			return err
		}
	}
	parts := []string{`"` + bin + `"`}
	for _, a := range s.Args {
		parts = append(parts, `"`+a+`"`)
	}
	verb := "create"
	if exists {
		verb = "config"
	}
	if err := command("sc.exe", verb, s.WinName, "binPath=", strings.Join(parts, " "), "start=", "auto", "DisplayName=", s.Description); err != nil {
		return err
	}
	// Redémarre après 10 s en cas d'arrêt inattendu.
	if err := command("sc.exe", "failure", s.WinName, "reset=", "86400", "actions=", "restart/10000/restart/10000/restart/60000"); err != nil {
		log.Printf("redémarrage automatique non réglé : %v", err)
	}
	if err := command("sc.exe", "start", s.WinName); err != nil {
		return err
	}
	fmt.Printf("Service %s installé et démarré.\n", s.WinName)
	return nil
}

func stopService(name string) {
	command("sc.exe", "stop", name)
	time.Sleep(3 * time.Second) // laisse Windows libérer le fichier .exe
}

func (s Service) Uninstall() error {
	stopService(s.WinName)
	if err := command("sc.exe", "delete", s.WinName); err != nil {
		return err
	}
	fmt.Printf("Service %s retiré.\n", s.WinName)
	return nil
}

// Offline arrête le service le temps de fn, puis le relance.
func (s Service) Offline(_ string, fn func() error) (err error) {
	if command("sc.exe", "query", s.WinName) == nil {
		if e := command("sc.exe", "stop", s.WinName); e != nil && !strings.Contains(e.Error(), "1062") { // 1062 : déjà arrêté
			return fmt.Errorf("%w (lancez PowerShell en administrateur)", e)
		}
		time.Sleep(3 * time.Second)
		defer func() { err = errors.Join(err, command("sc.exe", "start", s.WinName)) }()
	}
	return fn()
}

// ProtectDir réserve le dossier à SYSTEM et aux administrateurs (SID, donc
// valable quelle que soit la langue de Windows).
// KeepOwner n'a rien à faire sous Windows : les droits viennent du dossier.
func KeepOwner(_ string, fn func() error) error { return fn() }

func ProtectDir(dir string) error {
	return command("icacls.exe", dir, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F")
}

// ---- Dialogue avec le gestionnaire de services Windows ----

var (
	advapi32        = syscall.NewLazyDLL("advapi32.dll")
	procDispatcher  = advapi32.NewProc("StartServiceCtrlDispatcherW")
	procRegister    = advapi32.NewProc("RegisterServiceCtrlHandlerExW")
	procSetStatus   = advapi32.NewProc("SetServiceStatus")
	errNotAService  = syscall.Errno(1063) // ERROR_FAILED_SERVICE_CONTROLLER_CONNECT
	serviceStopping = make(chan struct{}, 1)
)

const (
	stStopped, stStartPending, stStopPending, stRunning = 1, 2, 3, 4
	ctlStop, ctlInterrogate, ctlShutdown                = 1, 4, 5
)

type serviceStatus struct {
	Type, State, Accepted, Win32Exit, SpecificExit, CheckPoint, WaitHint uint32
}

type tableEntry struct {
	name *uint16
	proc uintptr
}

func (s Service) Run(fn func(context.Context) error) error {
	name, err := syscall.UTF16PtrFromString(s.WinName)
	if err != nil {
		return err
	}
	var handle uintptr
	set := func(state, exit uint32) {
		st := serviceStatus{Type: 0x10, State: state, Win32Exit: exit}
		if state == stRunning {
			st.Accepted = 1 | 4 // arrêt et extinction
		} else if state != stStopped {
			st.WaitHint = 30000
		}
		procSetStatus.Call(handle, uintptr(unsafe.Pointer(&st)))
	}
	handler := syscall.NewCallback(func(ctl, _, _, _ uintptr) uintptr {
		switch ctl {
		case ctlStop, ctlShutdown:
			set(stStopPending, 0)
			select {
			case serviceStopping <- struct{}{}:
			default:
			}
		case ctlInterrogate:
		default:
			return 120 // ERROR_CALL_NOT_IMPLEMENTED
		}
		return 0
	})
	main := syscall.NewCallback(func(_, _ uintptr) uintptr {
		handle, _, _ = procRegister.Call(uintptr(unsafe.Pointer(name)), handler, 0)
		if handle == 0 {
			return 0
		}
		set(stStartPending, 0)
		if s.LogFile != "" {
			rotate(s.LogFile)
			if f, err := os.OpenFile(s.LogFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
				log.SetOutput(f)
			}
		}
		ctx, cancel := context.WithCancel(context.Background())
		go func() { <-serviceStopping; cancel() }()
		set(stRunning, 0)
		if err := fn(ctx); err != nil && ctx.Err() == nil {
			log.Printf("Erreur : %v", err)
			// Quitter sans prévenir Windows déclenche le redémarrage automatique.
			os.Exit(1)
		}
		set(stStopped, 0)
		return 0
	})
	table := [2]tableEntry{{name, main}}
	r, _, e := procDispatcher.Call(uintptr(unsafe.Pointer(&table[0])))
	if r != 0 {
		return nil
	}
	if !errors.Is(e, errNotAService) {
		return fmt.Errorf("gestionnaire de services : %w", e)
	}
	// Lancé à la main, dans une console.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return fn(ctx)
}

func rotate(path string) {
	if st, err := os.Stat(path); err == nil && st.Size() > 10<<20 {
		os.Remove(path + ".1")
		os.Rename(path, path+".1")
	}
}
