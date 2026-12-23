package agent

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"strings"

	"certmanager/internal/proto"
)

func discoverPaths() []string { return nil }

// localServices lit les magasins de la machine et la liste des ports ouverts.
func localServices(ctx context.Context, f *findings) ([]listener, error) {
	text, err := powershellFull(ctx, "discover")
	if err != nil {
		return nil, fmt.Errorf("Magasins Windows et ports illisibles : %w", err)
	}
	return uniqueListeners(parseWindows(text, f)), nil
}

func parseWindows(text string, f *findings) (out []listener) {
	for _, line := range strings.Split(text, "\n") {
		p := strings.Split(strings.TrimSpace(line), "\t")
		switch {
		case p[0] == "CERT" && len(p) == 3:
			if raw, err := base64.StdEncoding.DecodeString(p[2]); err == nil {
				f.add(raw, proto.Place{Kind: "store", Where: p[1]})
			}
		case p[0] == "PORT" && len(p) == 4:
			if ip := net.ParseIP(p[1]); ip != nil {
				out = append(out, newListener(ip, p[2], p[3]))
			}
		}
	}
	return
}
