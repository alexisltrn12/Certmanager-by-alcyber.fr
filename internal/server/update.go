package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"sync"
	"time"

	"certmanager/internal/proto"
	"certmanager/internal/signing"
)

const (
	// GitHub accepte 60 demandes par heure et par adresse, sans compte.
	updateEvery = 5 * time.Minute
	// Une panne passagère ne se signale pas : seulement l'absence de réponse depuis ce délai.
	updateStale = 24 * time.Hour
	// Les programmes puis l'image Docker n'arrivent que quelques minutes après la publication.
	updateSettle = 10 * time.Minute
)

// updateCheck retient la dernière version publiée sur GitHub. Rien n'est installé ni téléchargé ici : voir server_update.go.
type updateCheck struct {
	url string

	mu        sync.Mutex
	version   string
	published time.Time
	okAt      time.Time
	failed    bool
}

func newUpdateCheck() *updateCheck {
	return &updateCheck{url: "https://api.github.com/repos/alexisltrn12/Certmanager-by-alcyber.fr/releases/latest"}
}

func (u *updateCheck) run(ctx context.Context) {
	for {
		u.check(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-time.After(updateEvery):
		}
	}
}

func (u *updateCheck) check(ctx context.Context, now time.Time) error {
	version, published, err := latestRelease(ctx, u.url)
	if ctx.Err() != nil {
		return err
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if err != nil {
		if !u.failed { // une ligne par panne, pas une par essai
			log.Printf("recherche d'une nouvelle version : %v", err)
		}
		u.failed = true
		return err
	}
	u.failed, u.okAt = false, now
	if version != "" && now.Sub(published) >= updateSettle {
		u.version, u.published = version, published
	}
	return nil
}

// latestRelease renvoie une version vide si les programmes de la dernière publication ne sont pas encore prêts.
func latestRelease(ctx context.Context, url string) (string, time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return "", time.Time{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", time.Time{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", time.Time{}, errors.New(resp.Status)
	}
	var r struct {
		Tag       string     `json:"tag_name"`
		Published time.Time  `json:"published_at"`
		Assets    []struct{} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&r); err != nil {
		return "", time.Time{}, err
	}
	if len(r.Tag) < 2 || r.Tag[0] != 'v' || len(r.Assets) == 0 {
		return "", time.Time{}, nil
	}
	return r.Tag[1:], r.Published, nil
}

type updateView struct {
	Version   string     `json:"version"` // vide si le serveur est à jour
	Published *time.Time `json:"published"`
	URL       string     `json:"url"`
	Failed    bool       `json:"failed"` // GitHub ne répond pas
	Docker    bool       `json:"docker"`
}

var inDocker = sync.OnceValue(func() bool { _, err := os.Stat("/.dockerenv"); return err == nil })

func (u *updateCheck) view(now time.Time) updateView {
	u.mu.Lock()
	defer u.mu.Unlock()
	v := updateView{URL: releasesURL, Docker: inDocker(), Failed: u.failed && now.Sub(u.okAt) > updateStale}
	if signing.Newer(u.version, proto.AgentVersion) { // refuse aussi un numéro mal écrit
		v.Version, v.Published, v.URL = u.version, &u.published, releasesURL+"/tag/v"+u.version
	}
	return v
}
