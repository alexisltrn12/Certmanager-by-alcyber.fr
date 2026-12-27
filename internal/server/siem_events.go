package server

import (
	"fmt"
	"net/http"
	"strings"
)

// eventKind donne à un message du journal un code stable et le nom de ses valeurs, pour écrire des règles dans un SIEM.
// Un nom vide ignore la valeur, « nom=valeur » en ajoute une fixe.
type eventKind struct {
	code   string
	fields []string
}

// Le texte affiché peut être reformulé ; le code, lui, ne doit plus changer une fois publié.
var eventKinds = map[string]eventKind{
	// Connexions et comptes
	"Connexion de %s depuis %s":                                                             {"login.success", []string{"user", "srcip"}},
	"Connexion de %s (%s) depuis %s":                                                        {"login.success", []string{"user", "role", "srcip"}},
	"Connexion refusée pour %q depuis %s":                                                   {"login.refused", []string{"user", "srcip"}},
	"Mot de passe refusé depuis %s":                                                         {"login.refused", []string{"srcip", "user=" + adminLogin}},
	"Code de double authentification refusé pour %s depuis %s":                              {"totp.refused", []string{"user", "srcip"}},
	"Code de secours utilisé par %s depuis %s, il en reste %d":                              {"totp.recovery_used", []string{"user", "srcip"}},
	"Double authentification activée pour %s depuis %s":                                     {"totp.enabled", nil},
	"Nouveaux codes de secours créés pour %s depuis %s":                                     {"totp.recovery_created", nil},
	"Double authentification désactivée pour %s depuis %s":                                  {"totp.disabled", nil},
	"Double authentification désactivée depuis la ligne de commande du serveur":             {"totp.disabled", []string{"user=" + adminLogin}},
	"Double authentification de %s réinitialisée par %s":                                    {"totp.reset", []string{"account", "user"}},
	"Mot de passe administrateur modifié":                                                   {"password.changed", nil},
	"Droits de %s changés dans l'annuaire : %s":                                             {"account.role_changed", []string{"account", "role"}},
	"%s n'a plus accès dans l'annuaire : session fermée":                                    {"account.access_lost", []string{"account"}},
	"Trop d'essais pour le compte %s : connexion par annuaire suspendue 15 minutes au plus": {"account.locked", []string{"account"}},

	// Clés API
	"Clé API %q créée par %s, droits : %s, valable jusqu'au %s":           {"apikey.created", []string{"api_key", "", "role"}},
	"Clé API %q créée par %s, droits : %s, sans expiration":               {"apikey.created", []string{"api_key", "", "role"}},
	"Clé API %q supprimée par %s":                                         {"apikey.deleted", []string{"api_key", "user"}},
	"Clé API %q supprimée : %s n'est plus administrateur dans l'annuaire": {"apikey.deleted", []string{"api_key", "account"}},
	"Clés API de %s non supprimées : %v":                                  {"apikey.delete_failed", []string{"account", "reason"}},
	"Clé API %q, depuis %s : %s":                                          {"apikey.action", []string{"api_key", "srcip"}},
	"Clé API %q utilisée depuis %s":                                       {"apikey.used", []string{"api_key", "srcip"}},

	// Certificats
	"Demande du certificat %s auprès de %s":                                               {"cert.requested", []string{"certificate", "source"}},
	"Nouvelle version de %s, valable jusqu'au %s (%d déploiement(s) à faire)":             {"cert.new_version", []string{"certificate"}},
	"Échec de l'émission de %s : %v. Prochain essai le %s":                                {"cert.issue_failed", []string{"certificate", "reason"}},
	"Échec de l'émission de %s : %v. Aucun autre essai n'est prévu : relancez la demande": {"cert.issue_failed", []string{"certificate", "reason"}},
	"Le certificat %s expire le %s (moins de %d jour restant)":                            {"cert.expiring", []string{"certificate"}},
	"Le certificat %s expire le %s (%d jour restant)":                                     {"cert.expiring", []string{"certificate"}},
	"Renouvellement de %s demandé":                                                        {"cert.renew_requested", []string{"certificate"}},
	"CSR créée pour %s":                                                                   {"cert.csr_created", []string{"certificate"}},
	"CSR de renouvellement créée pour %s":                                                 {"cert.csr_created", []string{"certificate"}},
	"Réglages de renouvellement modifiés pour %s":                                         {"cert.settings_changed", []string{"certificate"}},
	"Clé privée de %s exportée (%s) par %s depuis %s":                                     {"cert.key_exported", []string{"certificate"}},
	"Le certificat %s a expiré le %s":                                                     {"cert.expired", []string{"certificate"}},
	"Le certificat %s expire le %s (%d jours restants)":                                   {"cert.expiring", []string{"certificate"}},
	"Certificats non gérés expirés ou bientôt expirés : %s":                               {"cert.unmanaged_expiring", nil},
	"Certificat %s mis à la corbeille":                                                    {"cert.trashed", []string{"certificate"}},
	"Certificat %s restauré":                                                              {"cert.restored", []string{"certificate"}},
	"Certificat %s restauré sous le nom %s":                                               {"cert.restored", []string{"", "certificate"}},
	"Certificat %s supprimé définitivement":                                               {"cert.deleted", []string{"certificate"}},
	"Certificat %s révoqué par %s (%d version(s))":                                        {"cert.revoked", []string{"certificate", "user"}},
	"Échec de la révocation de %s : %v":                                                   {"cert.revoke_failed", []string{"certificate", "reason"}},
	"Corbeille des certificats vidée : %s":                                                {"cert.trash_emptied", nil},
	"Enregistrement DNS %s non supprimé : %v":                                             {"cert.dns_cleanup_failed", []string{"", "reason"}},

	// Serveurs et installations
	"Code d'enrôlement créé":                                                       {"agent.token_created", nil},
	"Serveur %s ajouté (%s) depuis %s":                                             {"agent.added", []string{"server"}},
	"Serveur %s retiré, son accès est révoqué":                                     {"agent.removed", []string{"server"}},
	"Le serveur %s ne répond plus depuis plus d'une heure":                         {"agent.offline", []string{"server"}},
	"Le serveur %s répond de nouveau":                                              {"agent.online", []string{"server"}},
	"Le serveur %s se connecte depuis une nouvelle adresse : %s au lieu de %s":     {"agent.address_changed", []string{"server", "address", "previous"}},
	"Nouvelle adresse %s du serveur %s confirmée par %s":                           {"agent.address_confirmed", []string{"address", "server"}},
	"Copie bloquée : une autre machine (%s, %s) utilise l'accès du serveur %s":     {"agent.clone_blocked", []string{"clone", "address", "server"}},
	"Le serveur %s revient d'un état antérieur (%s, %s) : il est de nouveau admis": {"agent.restored", []string{"server", "", "address"}},
	"Machine %s (%s) admise comme serveur %s par %s":                               {"agent.machine_confirmed", []string{"clone", "address", "server"}},
	"Mise à jour de l'agent de %s en version %s demandée":                          {"agent.update_requested", []string{"server"}},
	"Agent de %s mis à jour en version %s":                                         {"agent.updated", []string{"server"}},
	"Échec de la mise à jour de l'agent de %s : %s":                                {"agent.update_failed", []string{"server", "reason"}},
	"Déploiement de %s sur %s programmé (%s)":                                      {"deploy.created", []string{"certificate", "server"}},
	"Nouvelle installation de %s sur %s demandée par %s":                           {"deploy.retried", []string{"certificate", "server"}},
	"Déploiement retiré (les fichiers restent en place sur le serveur)":            {"deploy.removed", nil},
	"Gestion du site %s sur %s demandée par %s, avec le certificat %s":             {"site.manage_requested", []string{"site", "server", "", "certificate"}},
	"Retour à l'ancien certificat du site %s sur %s demandé par %s":                {"site.undo_requested", []string{"site", "server"}},
	"Site %s remis avec son ancien certificat sur %s":                              {"site.undone", []string{"site", "server"}},
	"Le site %s de %s n'a pas pu revenir à son ancien certificat : %s":             {"site.undo_failed", []string{"site", "server", "reason"}},
	"Certificat %s remis à %s":                                                     {"deploy.delivered", []string{"certificate", "server"}},
	"%s installé sur %s":                                                           {"deploy.installed", []string{"certificate", "server"}},
	"Échec de l'installation de %s sur %s : %s":                                    {"deploy.failed", []string{"certificate", "server", "reason"}},

	// Autorités internes
	"Clé de l'autorité interne %q chiffrée":          {"ca.key_encrypted", []string{"source"}},
	"Clé de l'autorité interne %q non chiffrée : %v": {"ca.key_not_encrypted", []string{"source", "reason"}},

	"Autorité interne %q créée par %s pour %s":                                                     {"ca.local_created", []string{"source", "user"}},
	"Durée des certificats de l'autorité interne %q réglée sur %d jour(s) par %s":                  {"ca.local_changed", []string{"source", "", "user"}},
	"L'autorité interne %q expire le %s : créez-en une autre et installez-la sur vos postes avant": {"ca.local_expiring", []string{"source"}},

	"Nouvelle autorité interne créée, l'actuelle expire le %s. Les agents la reçoivent avant le changement":                       {"ca.created", nil},
	"Remplacement de l'autorité interne demandé par %s":                                                                           {"ca.replace_requested", []string{"user"}},
	"Autorité interne remplacée, tous les serveurs connaissent la nouvelle":                                                       {"ca.replaced", nil},
	"Autorité interne remplacée. Ces serveurs ne connaissent pas encore la nouvelle : %s":                                         {"ca.replaced", nil},
	"Autorité interne volée, remplacée en urgence par %s. Serveurs à relier à nouveau : %d":                                       {"ca.replaced_stolen", []string{"user"}},
	"Ancienne autorité interne retirée":                                                                                           {"ca.retired", nil},
	"L'ancienne autorité interne expire le %s. Ces serveurs ne connaissent pas la nouvelle et ne pourront plus se connecter : %s": {"ca.agents_left_behind", nil},
	"Échec du remplacement de l'autorité interne : %v":                                                                            {"ca.replace_failed", []string{"reason"}},
	"Commande pour relier à nouveau les serveurs créée par %s":                                                                    {"agent.relink_created", []string{"user"}},
	"Serveur %s relié à nouveau depuis %s":                                                                                        {"agent.relinked", []string{"server"}},

	// Réglages
	"Source %s ajoutée (%s, DNS chez %s)":         {"settings.source_added", []string{"source", "authority", "dns"}},
	"Clé %s remplacée pour %s":                    {"settings.source_token_changed", []string{"dns", "source"}},
	"Source %s renommée en %s":                    {"settings.source_renamed", []string{"previous", "source"}},
	"Source %s supprimée":                         {"settings.source_deleted", []string{"source"}},
	"Analyse du réseau réglée par %s : %s":        {"settings.scan_changed", nil},
	"Analyse du réseau désactivée par %s":         {"settings.scan_disabled", nil},
	"Mot de passe PFX par défaut défini par %s":   {"settings.pfx_password_set", nil},
	"Mot de passe PFX par défaut supprimé par %s": {"settings.pfx_password_deleted", nil},
	"Annuaire %s relié par %s. Administrateurs : %s. Opérateurs : %s. Lecture seule : %s": {"settings.ldap_changed", []string{"", "user"}},
	"Connexion par annuaire désactivée par %s":                                            {"settings.ldap_disabled", []string{"user"}},
	"Notifications par e-mail réglées sur %s par %s":                                      {"settings.mail_changed", nil},
	"Notifications par e-mail désactivées par %s":                                         {"settings.mail_disabled", nil},
	"Choix des notifications modifié par %s":                                              {"settings.notify_changed", nil},
	"Textes des e-mails modifiés par %s":                                                  {"settings.mail_texts_changed", nil},
	"Adresse de l'interface réglée sur %s par %s":                                         {"settings.web_changed", []string{"", "user"}},
	"Adresse de l'interface retirée par %s":                                               {"settings.web_removed", []string{"user"}},
	"Port des machines extérieures réglé sur %s par %s":                                   {"settings.outside_changed", []string{"", "user"}},
	"Port des machines extérieures fermé par %s":                                          {"settings.outside_closed", []string{"user"}},
	"Port des machines extérieures non ouvert : %v":                                       {"settings.outside_failed", []string{"reason"}},
	"Le port des agents est toujours fermé sur la machine de Certmanager. Dans compose.yaml, sous « ports », il manque la ligne %s": {"settings.outside_unreachable", []string{"port"}},
	"Déconnexion après %d minutes sans activité, réglée par %s":                                                                     {"settings.idle_changed", []string{"minutes", "user"}},
	"Déconnexion en cas d'inactivité désactivée par %s":                                                                             {"settings.idle_disabled", []string{"user"}},
	"Alerte non envoyée : %v": {"alert.not_sent", []string{"reason"}},

	// Mise à jour du serveur lui-même
	"Mise à jour de Certmanager en version %s demandée par %s":  {"server.update_requested", []string{"version", "user"}},
	"Mise à jour de Certmanager en version %s réussie":          {"server.updated", []string{"version"}},
	"Échec de la mise à jour de Certmanager en version %s : %v": {"server.update_failed", []string{"version", "reason"}},

	// Sauvegarde
	"Sauvegarde automatique vers %s réglée par %s": {"backup.changed", nil},
	"Nouvelle clé de restauration %s choisie par %s : gardez aussi l'ancienne, nécessaire pour les sauvegardes déjà faites": {"backup.key_changed", nil},
	"Sauvegarde automatique désactivée par %s":                                          {"backup.disabled", nil},
	"Rappel de sauvegarde masqué par %s":                                                {"backup.reminder_hidden", nil},
	"Sauvegarde %s envoyée et vérifiée : %d certificat(s), %d serveur(s)":               {"backup.done", nil},
	"Sauvegarde non faite, nouvel essai à %s : %v":                                      {"backup.retry", []string{"", "reason"}},
	"Aucune sauvegarde n'a réussi depuis %d essais : %v":                                {"backup.failed", []string{"", "reason"}},
	"Sauvegarde faite, mais une clé privée est déjà illisible sur ce serveur pour : %s": {"backup.unreadable_keys", nil},
	"Anciennes sauvegardes non effacées : %v":                                           {"backup.cleanup_failed", []string{"reason"}},
	"Restauration de %s testée avec succès par %s : %d certificat(s), %d serveur(s)":    {"backup.restore_tested", nil},
	"Échec du test de restauration demandé par %s : %v":                                 {"backup.restore_test_failed", []string{"", "reason"}},

	// Envoi vers le SIEM lui-même
	"Envoi du journal vers le SIEM %s réglé par %s":     {"siem.changed", nil},
	"Envoi du journal vers le SIEM %s désactivé par %s": {"siem.disabled", nil},
	"Le SIEM %s ne reçoit plus le journal : %v":         {"siem.unreachable", []string{"", "reason"}},
	"Le SIEM %s reçoit de nouveau le journal":           {"siem.restored", nil},
}

// auditLine est une ligne d'audit.log. Les champs en plus d'Event n'y sont que pour le SIEM.
type auditLine struct {
	Event
	ID     string            `json:"id,omitempty"`
	Code   string            `json:"event,omitempty"`
	Fields map[string]string `json:"fields,omitempty"`
}

// newAuditLine relève l'auteur dans la demande, si elle vient d'une session, et les valeurs nommées du message.
func (s *Server) newAuditLine(r *http.Request, e Event, format string, a []any) auditLine {
	k := eventKinds[format]
	f := map[string]string{}
	if r != nil {
		f["srcip"] = clientIP(r)
		if x, ok := s.session(r); ok {
			f["user"] = x.login
			if x.local() {
				f["user"] = adminLogin
			}
			if x.keyID != "" {
				f["api_key"] = x.keyName
			}
		}
	}
	for i, name := range k.fields {
		if n, v, ok := strings.Cut(name, "="); ok {
			f[n] = v
		} else if name != "" && i < len(a) {
			v := fmt.Sprint(a[i])
			if v == localAdmin {
				v = adminLogin
			}
			f[name] = v
		}
	}
	return auditLine{Event: e, ID: newID(), Code: k.code, Fields: f}
}
