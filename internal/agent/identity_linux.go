package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
)

func machineID() string {
	for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if b, err := os.ReadFile(p); err == nil && len(strings.TrimSpace(string(b))) == 32 {
			return string(b)
		}
	}
	return ""
}

// hardwareAddrs renvoie les adresses des cartes réseau. Un conteneur n'a pas de vraie carte : on y prend
// ses interfaces, sauf celles que créent Docker ou libvirt et celles dont l'adresse est tirée au sort au démarrage.
func hardwareAddrs() []string {
	var cards, others []string
	for _, i := range interfaces() {
		dir, mac := filepath.Join("/sys/class/net", i.Name), i.HardwareAddr.String()
		if _, err := os.Stat(filepath.Join(dir, "device")); err == nil {
			cards = append(cards, mac)
			continue
		}
		kind, _ := os.ReadFile(filepath.Join(dir, "addr_assign_type"))
		if strings.TrimSpace(string(kind)) == "1" || slices.ContainsFunc([]string{"docker", "br-", "veth", "virbr", "cni", "flannel", "cali"},
			func(p string) bool { return strings.HasPrefix(i.Name, p) }) {
			continue
		}
		others = append(others, mac)
	}
	if len(cards) > 0 {
		return cards
	}
	return others
}
