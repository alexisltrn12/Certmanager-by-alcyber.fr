//go:build !linux

package agent

import (
	"context"
	"errors"

	"certmanager/internal/proto"
)

func (c *Config) readWeb(context.Context, string, bool) (*webConf, error) {
	return nil, errors.New("la gestion d'un site existant n'existe que sous Linux")
}

func (c *Config) webSites(context.Context) ([]proto.Site, []string) { return nil, nil }

func certbotUse(context.Context) []proto.Certbot { return nil }
