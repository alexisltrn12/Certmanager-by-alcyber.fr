package server

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"testing"
)

func TestNotifyChoice(t *testing.T) {
	s, c := newTest(t)
	s.cfg.Alerts.WebhookURL = "http://127.0.0.1:1"
	sent := func(topic string) bool {
		t.Helper()
		s.queue(alert{topic: topic, msg: "x"})
		select {
		case <-s.notifyCh:
			return true
		default:
			return false
		}
	}
	if !sent(aboutRenew) || !sent(aboutFound) || sent(aboutInstalled) {
		t.Error("choix de départ incorrect")
	}
	// Cases d'une version antérieure : reprises, y compris après un nouveau réglage du serveur d'e-mail.
	s.store.Update(func(d *DB) error {
		d.Mail = &MailSettings{Successes: true, FoundOff: true, AddressOff: true, Days: []int{9}}
		return nil
	})
	old := func(when string) {
		t.Helper()
		if sent(aboutFound) || sent(aboutAddress) || !sent(aboutRenewed) || !sent(aboutInstalled) || !sent(aboutOffline) || !slices.Equal(s.alertDays(), []int{9}) {
			t.Errorf("anciennes cases perdues %s", when)
		}
	}
	old("à la mise à jour")
	c.call("DELETE", "/api/mail", nil)
	old("en désactivant l'e-mail")

	for _, days := range [][]int{{}, {0}, {366}} {
		if code, _ := c.call("POST", "/api/notify", map[string]any{"days": days}); code != 400 {
			t.Errorf("rappels acceptés : %v", days)
		}
	}
	if code, out := c.call("POST", "/api/notify", map[string]any{"topics": map[string]bool{aboutRenew: false, aboutFound: true, "inconnu": true}, "days": []int{14, 3}}); code != 200 {
		t.Fatal(out)
	}
	if sent(aboutRenew) || !sent(aboutFound) || !sent(aboutRenewed) || !slices.Equal(s.alertDays(), []int{14, 3}) {
		t.Error("choix non suivi")
	}
	if _, ok := s.store.View().Notify.Topics["inconnu"]; ok {
		t.Error("sujet inconnu enregistré")
	}
	s.event("error", "Échec de l'émission de %s : %v. Prochain essai le %s", "a", "b", "c")
	if len(s.notifyCh) > 0 || s.store.View().Events[len(s.store.View().Events)-1].Level != "error" {
		t.Error("un sujet décoché doit rester dans le journal, sans envoi")
	}
	s.event("error", "Le serveur %s ne répond plus depuis plus d'une heure", "a")
	if len(s.notifyCh) != 1 {
		t.Error("sujet coché non envoyé")
	}
	_, out := c.call("GET", "/api/state", nil)
	if n := out["notify"].(map[string]any); n[aboutRenew] != false || len(n) != len(defaultTopics) {
		t.Errorf("%v", n)
	}
}

// Une nouvelle bonne nouvelle sans sujet partirait comme un problème.
func TestTopics(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	calls, found := regexp.MustCompile(`s\.success\([^,]+, ("(?:[^"\\]|\\.)*")`), 0
	for _, f := range files {
		if regexp.MustCompile(`_test\.go$`).MatchString(f) {
			continue
		}
		b, _ := os.ReadFile(f)
		for _, m := range calls.FindAllStringSubmatch(string(b), -1) {
			format, _ := strconv.Unquote(m[1])
			if found++; topicOf(format) == aboutSystem {
				t.Errorf("%s : sujet manquant pour %q", f, format)
			}
		}
	}
	codes := map[string]bool{}
	for _, k := range eventKinds {
		codes[k.code] = true
	}
	for code, x := range topicCodes {
		if _, ok := defaultTopics[x.topic]; !ok || !codes[code] {
			t.Errorf("%s → %s : code ou sujet inconnu", code, x.topic)
		}
		for _, m := range x.marks {
			if m != "" && !slices.Contains(mailTemplates[x.topic].marks, m) {
				t.Errorf("%s : repère %s non proposé", code, m)
			}
		}
	}
	for topic := range defaultTopics {
		x, ok := mailTemplates[topic]
		if !ok || x.subject == "" || x.sample == "" {
			t.Errorf("%s : modèle d'e-mail manquant", topic)
		}
		for _, m := range x.marks {
			if sampleValues[m] == "" {
				t.Errorf("%s : pas d'exemple pour %s", topic, m)
			}
		}
	}
	if found < 3 {
		t.Errorf("relevé incomplet : %d", found)
	}
}
