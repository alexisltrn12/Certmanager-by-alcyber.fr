//go:build !linux

package agent

import (
	"context"
	"errors"

	"certmanager/internal/proto"
)

func (c *Config) readWeb(context.Context, string, bool, *container) (*webConf, error) {
	return nil, errors.New("la gestion d'un site existant n'existe que sous Linux")
}

func findContainer(context.Context, string, string) (*container, error) {
	return nil, errors.New("la gestion d'un site existant n'existe que sous Linux")
}

func containerHook(*container, string) (Hook, error) { return Hook{}, errUnusual }

func containerRunning(context.Context, string) bool { return false }

func (c *Config) webSites(context.Context) ([]proto.Site, []string) { return nil, nil }

func certbotUse(context.Context, []proto.Site) []proto.Certbot { return nil }
