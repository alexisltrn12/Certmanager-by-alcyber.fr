package server

import (
	"fmt"
	"maps"
	"net/http"
	"slices"
)

// Sujets de notification, choisis un par un dans « Réglages ». Le journal, lui, garde toujours tout.
const (
	aboutRenew     = "renew"
	aboutInstall   = "install"
	aboutExpiry    = "expiry"
	aboutFound     = "found"
	aboutOffline   = "offline"
	aboutAddress   = "address"
	aboutClone     = "clone"
	aboutBackup    = "backup"
	aboutUpdate    = "update"
	aboutSystem    = "system"
	aboutRenewed   = "renewed"
	aboutInstalled = "installed"
	aboutUpdated   = "updated"
)

// defaultTopics donne le choix de départ : les problèmes, mais pas les bonnes nouvelles.
var defaultTopics = map[string]bool{
	aboutRenew: true, aboutInstall: true, aboutExpiry: true, aboutFound: true, aboutOffline: true, aboutAddress: true, aboutClone: true,
	aboutBackup: true, aboutUpdate: true, aboutSystem: true, aboutRenewed: false, aboutInstalled: false, aboutUpdated: false,
}

// goodNews : ces sujets ne signalent aucun problème.
func goodNews(topic string) bool {
	on, ok := defaultTopics[topic]
	return ok && !on
}

type topicEvent struct {
	topic string
	marks []string // repères des modèles d'e-mail, dans l'ordre des valeurs du message ; "" pour en passer une
}

// topicCodes range les événements du journal, par code, dans un sujet. Les autres erreurs vont dans aboutSystem.
var topicCodes = map[string]topicEvent{
	"cert.issue_failed":      {aboutRenew, []string{"certificat", "raison", "essai"}},
	"deploy.failed":          {aboutInstall, []string{"certificat", "serveur", "raison"}},
	"site.undo_failed":       {aboutInstall, []string{"", "serveur", "raison"}},
	"cert.expired":           {aboutExpiry, []string{"certificat", "expiration"}},
	"cert.expiring":          {aboutExpiry, []string{"certificat", "expiration", "jours"}},
	"ca.local_expiring":      {aboutExpiry, nil},
	"agent.offline":          {aboutOffline, []string{"serveur"}},
	"backup.failed":          {aboutBackup, []string{"", "raison"}},
	"backup.unreadable_keys": {aboutBackup, nil},
	"agent.update_failed":    {aboutUpdate, []string{"serveur", "raison"}},
	"server.update_failed":   {aboutUpdate, []string{"version", "raison"}},
	"cert.new_version":       {aboutRenewed, []string{"certificat", "expiration"}},
	"deploy.installed":       {aboutInstalled, []string{"certificat", "serveur"}},
	"server.updated":         {aboutUpdated, []string{"version"}},
}

func topicOf(format string) string {
	if t := topicCodes[eventKinds[format].code]; t.topic != "" {
		return t.topic
	}
	return aboutSystem
}

// alert est une notification à envoyer. values remplit les repères des modèles d'e-mail.
type alert struct {
	topic, msg string
	values     map[string]string
}

func eventAlert(format string, a []any) alert {
	n := alert{topicOf(format), fmt.Sprintf(format, a...), map[string]string{}}
	for i, m := range topicCodes[eventKinds[format].code].marks {
		if m != "" && i < len(a) {
			n.values[m] = fmt.Sprint(a[i])
		}
	}
	return n
}

// NotifySettings est le choix fait dans l'interface. Un sujet absent, ajouté depuis, suit defaultTopics.
type NotifySettings struct {
	Topics map[string]bool `json:"topics"`
	Days   []int           `json:"days"` // rappels avant l'expiration
}

// notifyChoice reprend les cases des versions antérieures à la 1.31 tant qu'aucun choix n'est enregistré.
func (db *DB) notifyChoice() *NotifySettings {
	if db.Notify != nil {
		return db.Notify
	}
	n := &NotifySettings{Topics: map[string]bool{}}
	if m := db.Mail; m != nil {
		n.Topics[aboutFound], n.Topics[aboutAddress] = !m.FoundOff, !m.AddressOff
		n.Topics[aboutRenewed], n.Topics[aboutInstalled], n.Topics[aboutUpdated] = m.Successes, m.Successes, m.Successes
		n.Days = m.Days
	}
	return n
}

func (db *DB) topics() map[string]bool {
	out := maps.Clone(defaultTopics)
	for k, v := range db.notifyChoice().Topics {
		if _, ok := out[k]; ok {
			out[k] = v
		}
	}
	return out
}

func (s *Server) wants(topic string) bool { return s.store.View().topics()[topic] }

func (s *Server) alertDays() []int {
	if d := s.store.View().notifyChoice().Days; len(d) > 0 {
		return d
	}
	return s.cfg.Alerts.Days
}

func (s *Server) notifySave(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Topics map[string]bool
		Days   []int
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	for _, d := range in.Days {
		if d < 1 || d > 365 {
			return nil, bad("les rappels doivent être compris entre 1 et 365 jours")
		}
	}
	if len(in.Days) == 0 {
		return nil, bad("indiquez au moins un rappel avant l'expiration, par exemple 30")
	}
	if err := s.store.Update(func(d *DB) error {
		n := &NotifySettings{Topics: d.topics(), Days: slices.Clone(in.Days)}
		for k := range n.Topics {
			if v, ok := in.Topics[k]; ok {
				n.Topics[k] = v
			}
		}
		d.Notify = n
		return nil
	}); err != nil {
		return nil, err
	}
	s.eventBy(r, "info", "Choix des notifications modifié par %s", s.who(r))
	return nil, nil
}
