package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog/log"

	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/auth"
	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/config"
	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/database"
	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/metrics"
	appMW "github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/middleware"
	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/models"
	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/notify"
	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/privacy"
	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/validate"
	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/workers"
)

// NotifyQueue is a bounded channel for fire-and-forget security notifications.
type NotifyQueue = notify.Queue

func startNotifyQueue(ctx context.Context, db *sql.DB, encKey string,
	now func() time.Time, tick <-chan time.Time, stop func()) NotifyQueue {
	return notify.StartQueue(ctx, db, encKey, now, tick, stop)
}

type SecurityHandlers struct {
	db     *sql.DB
	svc    *auth.Service
	cfg    *config.Config
	notify NotifyQueue
}

func NewSecurityHandlers(db *sql.DB, svc *auth.Service, cfg *config.Config, notify NotifyQueue) *SecurityHandlers {
	return &SecurityHandlers{db: db, svc: svc, cfg: cfg, notify: notify}
}

func (h *SecurityHandlers) Register(r chi.Router, authMW func(http.Handler) http.Handler) {
	// /api/internal/alert is service-to-service, not operator-facing: the WAF
	// posts block notifications to it. It gets its own credential so the WAF
	// does not need the admin password (SECURE-AUTH-02). With no token
	// configured ServiceAuth returns authMW unchanged, which is the pre-upgrade
	// behaviour.
	alertToken := ""
	if h.cfg != nil {
		alertToken = h.cfg.AlertToken
	}
	r.With(appMW.ServiceAuth(alertToken, authMW)).Post("/api/internal/alert", h.ReceiveAlert)
	r.With(appMW.ServiceAuth(alertToken, authMW)).Post("/api/internal/signals", h.ReceiveSignals)
	r.With(authMW).Get("/api/security/rate-limits", h.GetRateLimits)
	r.With(authMW).Delete("/api/security/rate-limits/{ip}", h.ClearRateLimit)
	r.With(authMW).Get("/api/security/score", h.ScoreGone)
	r.With(authMW).Get("/api/security/cve", h.CVECheck)
	r.With(authMW).Post("/api/notifications/test", h.TestNotification)
	r.With(authMW).Get("/api/notifications/status", h.NotificationStatus)
}

func (h *SecurityHandlers) CVECheck(w http.ResponseWriter, r *http.Request) {
	cve := workers.GetCVEInfo()
	writeOK(w, cve)
}

func (h *SecurityHandlers) ReceiveAlert(w http.ResponseWriter, r *http.Request) {
	var alert models.InternalAlert
	if err := json.NewDecoder(r.Body).Decode(&alert); err != nil {
		writeError(w, http.StatusBadRequest, "invalid alert payload")
		return
	}
	if err := validate.Struct(&alert); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	event := map[string]any{
		"timestamp":  time.Now().Format(time.RFC3339),
		"event_type": alert.EventType,
		"message":    alert.Message,
		"level":      alert.Level,
	}
	for k, v := range alert.Details {
		event[k] = v
	}
	if ip, ok := event["client_ip"]; ok && privacy.Enabled(h.db) {
		event["client_ip"] = privacy.MaskIP(fmt.Sprint(ip))
	}
	// A block is also kept, so the access log row with the same event ID can
	// show its rules and be turned into a policy exception. The address is
	// stored as the notification carries it, masked in GDPR mode.
	if alert.EventType == "waf_block" {
		if ev, ok := wafEventFrom(event); ok {
			if err := database.StoreWAFEvent(h.db, ev); err != nil {
				log.Warn().Err(err).Str("event_id", ev.EventID).Msg("WAF event not stored")
			}
		}
	}
	// Non-blocking enqueue.
	select {
	case h.notify <- event:
	default:
		metrics.NotificationDropped()
		log.Warn().Msg("notification queue full; alert dropped")
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "success"})
}

// wafSignalReport is what the WAF posts to /api/internal/signals: the signals
// of one inspected request.
type wafSignalReport struct {
	EventID  string `json:"event_id"`
	TS       string `json:"ts"`
	ClientIP string `json:"client_ip"`
	Host     string `json:"host"`
	Blocked  bool   `json:"blocked"`
	Signals  []struct {
		Category string `json:"category"`
		Rule     string `json:"rule"`
		Observed bool   `json:"observed"`
	} `json:"signals"`
}

// Bounds on a signal report. The WAF is the process that parses what
// clients send, so what it posts is held to its own shape.
const (
	signalReportMaxBytes = 64 << 10
	signalReportMax      = 32
	signalNameMax        = 64
	signalHostMax        = 253
)

// ReceiveSignals stores the WAF's signals for the trajectory correlator.
// Unlike ReceiveAlert it notifies nobody: a signal on its own is not an
// alert. In GDPR mode it stores nothing: a trajectory is one client's, and
// a masked address (a.b.c.x) is a network, so storing signals under it
// would only read a network's mixed traffic as one client.
func (h *SecurityHandlers) ReceiveSignals(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, signalReportMaxBytes)
	var rep wafSignalReport
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(&rep); err != nil {
		writeError(w, http.StatusBadRequest, "invalid signal report")
		return
	}
	// One JSON value and nothing after it: Decode stops at the first value,
	// so without this a padded or doubled report would pass.
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeError(w, http.StatusBadRequest, "invalid signal report: data after the report")
		return
	}
	sigs, err := signalsFrom(rep)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if privacy.Enabled(h.db) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "success", "stored": 0, "reason": "gdpr_mode"})
		return
	}
	if err := database.StoreWAFSignals(h.db, sigs); err != nil {
		log.Warn().Err(err).Str("event_id", rep.EventID).Msg("WAF signals not stored")
		writeError(w, http.StatusInternalServerError, "signals not stored")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "success", "stored": len(sigs)})
}

// signalsFrom checks a report and turns it into rows: a time, a client
// address, and 1 to signalReportMax signals named in capitals and
// underscores.
func signalsFrom(rep wafSignalReport) ([]database.WAFSignal, error) {
	at, err := time.Parse(time.RFC3339Nano, rep.TS)
	if err != nil {
		return nil, fmt.Errorf("ts: not an RFC 3339 time")
	}
	if net.ParseIP(rep.ClientIP) == nil {
		return nil, fmt.Errorf("client_ip: not an address")
	}
	if len(rep.Host) > signalHostMax || rep.EventID == "" || len(rep.EventID) > signalNameMax {
		return nil, fmt.Errorf("host too long, or event_id missing or too long")
	}
	if len(rep.Signals) == 0 || len(rep.Signals) > signalReportMax {
		return nil, fmt.Errorf("signals: 1 to %d", signalReportMax)
	}
	out := make([]database.WAFSignal, 0, len(rep.Signals))
	for _, s := range rep.Signals {
		if !signalName(s.Category) || len(s.Rule) > signalNameMax {
			return nil, fmt.Errorf("signals: a category is capitals and underscores, a rule at most %d bytes", signalNameMax)
		}
		out = append(out, database.WAFSignal{At: at, ClientIP: rep.ClientIP, Host: rep.Host, Category: s.Category,
			Rule: s.Rule, Observed: s.Observed, Blocked: rep.Blocked, EventID: rep.EventID})
	}
	return out, nil
}

func signalName(s string) bool {
	if s == "" || len(s) > signalNameMax {
		return false
	}
	for _, c := range s {
		if (c < 'A' || c > 'Z') && c != '_' {
			return false
		}
	}
	return true
}

func (h *SecurityHandlers) GetRateLimits(w http.ResponseWriter, r *http.Request) {
	data := h.svc.RateLimitSnapshot()
	if data == nil {
		data = []map[string]any{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "success", "data": data,
		"meta": map[string]any{
			"max_attempts":   h.cfg.MaxAttempts,
			"window_seconds": int(h.cfg.RateLimitWindow.Seconds()),
		},
	})
}

func (h *SecurityHandlers) ClearRateLimit(w http.ResponseWriter, r *http.Request) {
	ip := chi.URLParam(r, "ip")
	if !h.svc.ClearRateLimit(ip) {
		writeError(w, http.StatusNotFound, fmt.Sprintf("no active rate limit for IP %s", ip))
		return
	}
	auditChange(h.db, r, "clear_sign_in_limit", ip, nil)
	writeJSON(w, http.StatusOK, map[string]string{"status": "success", "message": "Rate limit cleared for " + ip})
}

// ScoreGone answers the retired GET /api/security/score. The score added
// points for enable_ip_blacklist, enable_domain_blacklist, block_direct_ip and
// enable_waf, which nothing else read: Squid always denies the blacklists and
// direct-IP URLs and the WAF is always on the ICAP path, so a working install
// scored low and a switch in Settings raised the score without changing what
// the stack does. No page has shown the score since the Overview dropped it.
// Retired routes answer 410 naming what to use instead (CHANGELOG).
func (h *SecurityHandlers) ScoreGone(w http.ResponseWriter, _ *http.Request) {
	writeError(w, http.StatusGone, "removed: the security score counted settings nothing enforced; Settings > Overview lists what needs attention")
}

func (h *SecurityHandlers) TestNotification(w http.ResponseWriter, r *http.Request) {
	event := map[string]any{
		"timestamp":  time.Now().Format(time.RFC3339),
		"event_type": "notification_test",
		"message":    "This is a test notification from Secure Proxy Manager",
		"level":      "info",
		"client_ip":  r.RemoteAddr,
	}
	// Every channel that has all of its settings stored, whether or not alerts
	// are switched on, so a channel can be proven before alerts are turned on.
	// One attempt each, concurrently, and each channel's own result: the
	// response used to say "sent to all configured channels" after a send
	// whose outcome nobody looked at, with no channel configured, or with
	// alerts off.
	encKey := ""
	if h.cfg != nil {
		encKey = h.cfg.EncryptionKey
	}
	settings, enabled := loadNotificationSettings(h.db, encKey)
	results := deliverEach(buildDeliveries(settings, event), 1)
	delivered := 0
	for _, r := range results {
		if r.Delivered {
			delivered++
		}
	}
	var msg string
	switch {
	case len(results) == 0:
		msg = "No alert channel has all of its settings stored: nothing was sent"
	case delivered == len(results):
		msg = fmt.Sprintf("Delivered to all %d configured channels", len(results))
	default:
		msg = fmt.Sprintf("Delivered to %d of %d configured channels", delivered, len(results))
	}
	resp := map[string]any{
		"status":  "success",
		"message": msg,
		"data":    map[string]any{"notifications_enabled": enabled, "channels": results},
	}
	// This is the moment an operator concludes that notifications work, and it
	// is exactly where the gap is invisible: a test notification is generated
	// inside the backend and delivered, while WAF block alerts travel a
	// different path — the WAF POSTs them to /api/internal/alert — and are
	// dropped when INTERNAL_ALERT_TOKEN is unset, because the shipped compose no
	// longer hands the WAF the admin credential. Everything visible keeps
	// working, so the operator has no reason to look (SECURE-CONF-01).
	if h.cfg != nil && h.cfg.AlertToken == "" {
		resp["warning"] = "WAF block alerts are NOT being delivered: INTERNAL_ALERT_TOKEN is not set. " +
			"This test was generated by the backend and does not exercise that path. " +
			"Set INTERNAL_ALERT_TOKEN (openssl rand -hex 32) on both the waf and backend services, " +
			"or re-run deploy/install.sh, which adds it to an existing .env."
		resp["waf_alerts_delivered"] = false
	} else {
		resp["waf_alerts_delivered"] = true
	}
	writeJSON(w, http.StatusOK, resp)
}

// ── notification dispatcher ───────────────────────────────────────────────────

// titleCase replaces deprecated strings.Title — capitalises first letter of each word.
func titleCase(s string) string {
	words := strings.Fields(s)
	for i, w := range words {
		if len(w) > 0 {
			words[i] = strings.ToUpper(w[:1]) + w[1:]
		}
	}
	return strings.Join(words, " ")
}

// wafEventFrom reads a waf_block alert's details, as the WAF sends them
// (notifyBlock in waf-go/main.go). An alert with no event ID is not stored:
// nothing could look it up.
func wafEventFrom(d map[string]any) (database.WAFEvent, bool) {
	str := func(k string) string { v, _ := d[k].(string); return v }
	num := func(k string) int { v, _ := d[k].(float64); return int(v) }
	list := func(k string) []string {
		var out []string
		raw, _ := d[k].([]any)
		for _, v := range raw {
			if s, ok := v.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	e := database.WAFEvent{
		EventID: str("event_id"), ClientIP: str("client_ip"), Host: str("host"), Path: str("path"),
		URL: str("url"), Source: str("source"), BlockedBy: str("blocked_by"),
		Score: num("score"), CRSScore: num("crs_score"), Rules: list("rules"), ScoringRules: list("scoring_rules"),
		Categories: list("categories"),
	}
	raw, _ := d["crs_targets"].([]any)
	for _, v := range raw {
		m, _ := v.(map[string]any)
		rule, _ := m["rule"].(string)
		target, _ := m["target"].(string)
		if rule != "" && target != "" {
			e.CRSTargets = append(e.CRSTargets, database.WAFTarget{Rule: rule, Target: target})
		}
	}
	return e, e.EventID != ""
}
