package server

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"certmanager/internal/proto"
)

// API en lecture pour une application interne ou un outil de supervision. Elle n'est ouverte que s'il existe une clé.
//
// Rien ne s'y modifie. Le détail reprend les réponses données aux IA, construites champ par champ : ni clé privée,
// ni mot de passe, ni réglage. Les champs et les codes de cette API sont un contrat : on en ajoute, on n'en change pas.

const readPath = "/api/v1"

func (s *Server) readRoutes(mux *http.ServeMux) {
	route := func(path string, allowed []string, h func(APIKey, *http.Request) (any, error)) {
		mux.HandleFunc("GET "+readPath+path, func(w http.ResponseWriter, r *http.Request) {
			k, err := s.useKey(r, func(role string) bool { return slices.Contains(allowed, role) })
			if err != nil {
				w.Header().Set("Cache-Control", "no-store")
				keyRefuse(w, err)
				return
			}
			reply(func(http.ResponseWriter, *http.Request) (any, error) { return h(k, r) })(w, r)
		})
	}
	read := []string{"read"}
	route("/status", []string{"status", "read"}, s.readStatus)
	c := mcpCall{s: s} // pour la lecture seule : ces fonctions ne regardent pas la session

	route("/certificates", read, func(_ APIKey, r *http.Request) (any, error) {
		q := r.URL.Query()
		within, err := queryDays(q, "expires_within_days")
		if err != nil {
			return nil, err
		}
		return c.listCerts(r.Context(), listCertsIn{Within: within, Search: q.Get("search")})
	})
	route("/certificates/{ref}", read, func(_ APIKey, r *http.Request) (any, error) {
		if _, err := findCert(s.store.View(), r.PathValue("ref")); err != nil {
			return nil, errNotFound
		}
		return c.getCert(r.Context(), certIn{r.PathValue("ref")})
	})
	route("/servers", read, func(_ APIKey, r *http.Request) (any, error) { return c.listServers(r.Context(), noInput{}) })
	route("/installations", read, func(_ APIKey, r *http.Request) (any, error) {
		status, err := queryOne(r.URL.Query(), "status", "ok", "pending", "failed")
		if err != nil {
			return nil, err
		}
		return c.listDeploys(r.Context(), listDeploysIn{status})
	})
	route("/discovered-certificates", read, func(_ APIKey, r *http.Request) (any, error) {
		q := r.URL.Query()
		within, err := queryDays(q, "expires_within_days")
		if err != nil {
			return nil, err
		}
		managed, err := queryOne(q, "include_managed", "true", "false")
		if err != nil {
			return nil, err
		}
		return c.listFound(r.Context(), listFoundIn{Managed: managed == "true", Within: within})
	})
	route("/events", read, func(_ APIKey, r *http.Request) (any, error) { return s.readEvents(c, r.Context(), r.URL.Query()) })
}

func (s *Server) readEvents(c mcpCall, ctx context.Context, q url.Values) (any, error) {
	level, err := queryOne(q, "level", "info", "warn", "error")
	if err != nil {
		return nil, err
	}
	in := listEventsIn{Level: level, Search: q.Get("search")}
	if v := q.Get("limit"); v != "" {
		if in.Limit, err = strconv.Atoi(v); err != nil || in.Limit < 1 || in.Limit > 200 {
			return nil, errQuery("limit")
		}
	}
	return c.listEvents(ctx, in)
}

func errQuery(name string) error { return bad("paramètre %s incorrect", name) }

// queryOne refuse une valeur inconnue : une faute de frappe donnerait sinon une liste vide, donc rassurante.
func queryOne(q url.Values, name string, values ...string) (string, error) {
	v := q.Get(name)
	if v != "" && !slices.Contains(values, v) {
		return "", errQuery(name)
	}
	return v, nil
}

func queryDays(q url.Values, name string) (*int, error) {
	v := q.Get(name)
	if v == "" {
		return nil, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 || n > 36500 {
		return nil, errQuery(name)
	}
	return &n, nil
}

// ---- État ----

const (
	statusSoon    = 30             // jours
	statusUrgent  = 7              // jours
	renewLate     = 24 * time.Hour // retard au-delà duquel un renouvellement automatique compte comme un oubli
	backupLate    = 26 * time.Hour // une sauvegarde par jour, avec une marge
	statusOK      = "ok"
	statusWarning = "warning"
	statusBad     = "critical"
)

// statusReply ne contient que des nombres et des codes : aucun nom de machine, de domaine ni de compte.
type statusReply struct {
	Status     string    `json:"status"`      // ok | warning | critical
	StatusCode int       `json:"status_code"` // 0 | 1 | 2, pour les outils qui ne lisent que des nombres
	Problems   []string  `json:"problems"`
	Now        time.Time `json:"now"`
	Version    string    `json:"version"`

	Certificates  statusCerts    `json:"certificates"`
	Installations statusInstalls `json:"installations"`
	Servers       statusServers  `json:"servers"`
	Backup        statusBackup   `json:"backup"`
	Key           statusKey      `json:"key"`
}

type statusCerts struct {
	Total    int `json:"total"`
	Expiring int `json:"expiring"`
	Expired  int `json:"expired"`
	Failed   int `json:"failed"`
	Revoked  int `json:"revoked"`
	Within   int `json:"expiring_within_days"`
}

type statusInstalls struct {
	Total  int `json:"total"`
	Failed int `json:"failed"`
}

type statusServers struct {
	Total   int `json:"total"`
	Online  int `json:"online"`
	Offline int `json:"offline"`
}

type statusBackup struct {
	Status      string     `json:"status"` // ok | pending | late | failed | disabled
	OK          bool       `json:"ok"`
	LastSuccess *time.Time `json:"last_success"`
	AgeHours    *int       `json:"age_hours"`
	Failures    int        `json:"consecutive_failures"`
}

type statusKey struct {
	ExpiresAt *time.Time `json:"expires_at"` // null : sans expiration
	DaysLeft  *int       `json:"days_left"`
}

func (s *Server) readStatus(k APIKey, r *http.Request) (any, error) {
	days, err := queryDays(r.URL.Query(), "days")
	if err != nil {
		return nil, err
	}
	soon := statusSoon
	if days != nil {
		soon = *days
	}
	out := statusOf(s.store.View(), time.Now().UTC(), soon)
	if !k.ExpiresAt.IsZero() {
		out.Key = statusKey{&k.ExpiresAt, daysTo(k.ExpiresAt)}
	}
	return out, nil
}

func statusOf(db *DB, now time.Time, soon int) statusReply {
	day := 24 * time.Hour
	out := statusReply{Problems: []string{}, Now: now, Version: proto.AgentVersion}
	c, urgent := &out.Certificates, false
	c.Total, c.Within = len(db.Certificates), soon
	for _, x := range db.Certificates {
		if x.LastError != "" {
			c.Failed++
		}
		v := x.Current()
		if v == nil {
			continue
		}
		left := v.NotAfter.Sub(now)
		// Un certificat qui se renouvelle tout seul et sans erreur n'est pas à surveiller, même s'il est court.
		handled := x.Source == "issuer" && x.AutoRenew && x.LastError == "" && now.Before(x.RenewAt().Add(renewLate))
		switch {
		case v.revoked():
			c.Revoked++
		case left <= 0:
			c.Expired++
		case !handled:
			if left <= time.Duration(soon)*day {
				c.Expiring++
			}
			urgent = urgent || left <= time.Duration(min(soon, statusUrgent))*day
		}
	}

	out.Installations.Total = len(db.Deployments)
	for _, d := range db.Deployments {
		if d.Status == "failed" {
			out.Installations.Failed++
		}
	}

	out.Servers.Total = len(db.Agents)
	for _, a := range db.Agents {
		if now.Sub(a.LastSeen) < onlineFor {
			out.Servers.Online++
		}
	}
	out.Servers.Offline = out.Servers.Total - out.Servers.Online
	out.Backup = backupStatus(db, now)

	level := 0
	problem := func(found bool, severity int, code string) {
		if found {
			level = max(level, severity)
			out.Problems = append(out.Problems, code)
		}
	}
	problem(c.Expired > 0, 2, "certificates_expired")
	problem(urgent, 2, "certificates_expiring_urgent")
	problem(c.Expiring > 0, 1, "certificates_expiring")
	problem(c.Failed > 0, 1, "certificates_failed")
	problem(out.Installations.Failed > 0, 1, "installations_failed")
	problem(out.Servers.Offline > 0, 1, "servers_offline")
	switch b := out.Backup.Status; b {
	case "failed", "late":
		problem(true, 1, "backup_"+b)
	case "disabled": // sans alerte si l'administrateur a masqué le rappel : il sauvegarde autrement
		problem(!db.BackupQuiet, 1, "backup_disabled")
	}
	out.StatusCode, out.Status = level, []string{statusOK, statusWarning, statusBad}[level]
	return out
}

func backupStatus(db *DB, now time.Time) statusBackup {
	if db.Backup == nil {
		return statusBackup{Status: "disabled"}
	}
	b, st := statusBackup{Status: "pending"}, db.BackupState
	if st == nil {
		return b
	}
	b.Failures = st.Failures
	if !st.LastOK.IsZero() {
		age := int(now.Sub(st.LastOK) / time.Hour)
		b.LastSuccess, b.AgeHours = &st.LastOK, &age
	}
	switch {
	case st.Failures > 0:
		b.Status = "failed"
	case st.LastOK.IsZero():
	case now.Sub(st.LastOK) > backupLate:
		b.Status = "late"
	default:
		b.Status, b.OK = "ok", true
	}
	return b
}
