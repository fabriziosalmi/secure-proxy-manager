package notify

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/rs/zerolog/log"

	appcrypto "github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/crypto"
	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/metrics"
	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/netguard"
	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/workers"
)

var notifyChannels = []string{"webhook", "gotify", "teams", "telegram", "ntfy"}

const channelQueueSize = 64

// Tunable variables so tests can shorten timeouts/retries or swap the HTTP client.
var (
	Timeout    = 5 * time.Second
	Backoff    = func(attempt int) time.Duration { return time.Duration(1<<uint(attempt)) * time.Second }
	MaxTries   = 3
	HTTPClient = func() *http.Client { return netguard.NotifyClient(Timeout) }
)

// DeliveryResult is what one delivery came to, as the test endpoint reports it.
type DeliveryResult struct {
	Channel   string `json:"channel"`
	Delivered bool   `json:"delivered"`
	Status    int    `json:"status,omitempty"`
	Error     string `json:"error,omitempty"`
}

func describeDeliveryError(err error) string {
	var blocked *netguard.BlockedTargetError
	var dnsErr *net.DNSError
	var netErr net.Error
	var unknownCA x509.UnknownAuthorityError
	var badHost x509.HostnameError
	var invalid x509.CertificateInvalidError
	var recordErr tls.RecordHeaderError
	switch {
	case errors.As(err, &blocked):
		return "refused: the address belongs to this host or to the proxy stack"
	case errors.As(err, &dnsErr):
		return "the host name could not be resolved"
	case errors.As(err, &unknownCA), errors.As(err, &badHost), errors.As(err, &invalid), errors.As(err, &recordErr):
		return "the TLS handshake failed: the server's certificate is not trusted, or it does not speak HTTPS"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "the connection was refused"
	case errors.As(err, &netErr) && netErr.Timeout():
		return fmt.Sprintf("no answer within %s", Timeout)
	default:
		return "the connection failed"
	}
}

// DescribeDeliveryStatus names an HTTP status that is not a successful delivery.
func DescribeDeliveryStatus(status int) string {
	switch {
	case status >= 300 && status < 400:
		return fmt.Sprintf("the server answered with a redirect (HTTP %d), which is not followed", status)
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return fmt.Sprintf("the server refused the credentials (HTTP %d)", status)
	case status == http.StatusNotFound:
		return "the server has no such endpoint (HTTP 404)"
	default:
		return fmt.Sprintf("the server answered HTTP %d", status)
	}
}

// Delivery is one message prepared for one notification channel.
type Delivery struct {
	Channel string
	URL     string
	Body    []byte
	Headers map[string]string
}

// Fanout owns per-channel bounded queues and their worker goroutines.
type Fanout struct {
	queues map[string]chan Delivery
	once   sync.Once
}

// NewFanoutWithQueues constructs a Fanout backed by caller-supplied queues (for tests).
func NewFanoutWithQueues(queues map[string]chan Delivery) *Fanout {
	return &Fanout{queues: queues}
}

func newFanout() *Fanout {
	f := &Fanout{queues: make(map[string]chan Delivery, len(notifyChannels))}
	client := HTTPClient()
	for _, name := range notifyChannels {
		ch := make(chan Delivery, channelQueueSize)
		f.queues[name] = ch
		workers.Track(func() {
			for d := range ch {
				d.Send(client)
			}
		})
	}
	return f
}

// Submit queues a delivery for its channel without blocking, recording a failure if full.
func (f *Fanout) Submit(d Delivery) {
	q, ok := f.queues[d.Channel]
	if !ok {
		return
	}
	select {
	case q <- d:
	default:
		metrics.NotificationFailed(d.Channel)
		metrics.NotificationDropped()
		RecordDelivery(d.Channel, false, "too many alerts were waiting for this channel, so one was dropped")
		log.Warn().Str("channel", d.Channel).Msg("notification channel queue full; delivery dropped")
	}
}

func (f *Fanout) close() {
	f.once.Do(func() {
		for _, q := range f.queues {
			close(q)
		}
	})
}

// Send posts one delivery with bounded retries and backoff.
func (d Delivery) Send(client *http.Client) {
	d.SendTries(client, MaxTries)
}

// SendTries posts one delivery with a caller-specified attempt budget.
func (d Delivery) SendTries(client *http.Client, tries int) (res DeliveryResult) {
	res = DeliveryResult{Channel: d.Channel}
	defer func() { RecordDelivery(d.Channel, res.Delivered, res.Error) }()
	for attempt := 0; attempt < tries; attempt++ {
		req, err := http.NewRequest(http.MethodPost, d.URL, bytes.NewReader(d.Body))
		if err != nil {
			res.Error = "the URL cannot be used"
			metrics.NotificationFailed(d.Channel)
			return res
		}
		for k, v := range d.Headers {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err == nil {
			status := resp.StatusCode
			resp.Body.Close()
			res.Status, res.Error = status, ""
			if status < 300 {
				metrics.NotificationSent(d.Channel)
				res.Delivered = true
				return res
			}
			res.Error = DescribeDeliveryStatus(status)
			if status < 500 {
				metrics.NotificationFailed(d.Channel)
				log.Warn().Str("channel", d.Channel).Int("status", status).
					Msg("notification rejected: check the channel settings")
				return res
			}
		} else {
			res.Status, res.Error = 0, describeDeliveryError(err)
		}
		if attempt < tries-1 {
			time.Sleep(Backoff(attempt))
		}
	}
	metrics.NotificationFailed(d.Channel)
	log.Warn().Str("channel", d.Channel).Str("reason", res.Error).Msg("notification delivery failed after retries")
	return res
}

// LoadSettings reads and decrypts the notification settings. ok is false when
// notifications are disabled or the settings cannot be read.
func LoadSettings(db *sql.DB, encKey string) (map[string]string, bool) {
	rows, err := db.Query(
		"SELECT setting_name, setting_value FROM settings WHERE setting_name IN (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
		"enable_notifications", "webhook_url", "webhook_bearer_token", "gotify_url", "gotify_token",
		"teams_webhook_url", "telegram_bot_token", "telegram_chat_id",
		"ntfy_url", "ntfy_topic",
		SettingGroupWindow, SettingMaxPerHour, SettingNotifyWAFBlock, SettingNotifyLoginFailure, SettingNotifySystem,
		SettingNotifyTrajectory, SettingMinLevel,
	)
	if err != nil {
		return nil, false
	}
	defer rows.Close()
	settings := map[string]string{}
	for rows.Next() {
		var k, v string
		rows.Scan(&k, &v) //nolint:errcheck
		if appcrypto.IsSensitive(k) {
			dec, err := appcrypto.Decrypt(v, encKey)
			if err != nil {
				log.Warn().Str("key", k).Msg("notification setting cannot be decrypted: treated as not set")
				dec = ""
			}
			v = dec
		}
		settings[k] = v
	}
	return settings, settings["enable_notifications"] == "true"
}

var settingsGeneration atomic.Uint64

// SettingsChanged marks the queue's cached notification settings stale.
func SettingsChanged() { settingsGeneration.Add(1) }

// SettingsTTL is how long the queue reuses a read no handler has marked stale.
const SettingsTTL = 2 * time.Second

// SettingsGeneration returns the current settings generation counter (for tests).
func SettingsGeneration() uint64 { return settingsGeneration.Load() }

// SettingsLoad is the queue's settings reader; tests may wrap it to count reads.
var SettingsLoad = LoadSettings

type settingsCache struct {
	load     func() (map[string]string, bool)
	now      func() time.Time
	valid    bool
	gen      uint64
	at       time.Time
	settings map[string]string
	ok       bool
}

func (c *settingsCache) get() (map[string]string, bool) {
	gen := settingsGeneration.Load()
	if c.valid && gen == c.gen && c.now().Sub(c.at) < SettingsTTL {
		return c.settings, c.ok
	}
	settings, ok := c.load()
	c.valid = settings != nil
	c.gen, c.at, c.settings, c.ok = gen, c.now(), settings, ok
	return settings, ok
}

// PlanNotifications returns the deliveries an event produces under current settings.
func PlanNotifications(db *sql.DB, encKey string, event map[string]any) []Delivery {
	settings, ok := LoadSettings(db, encKey)
	if !ok {
		return nil
	}
	return BuildDeliveries(settings, event)
}

// SendSecurityNotification delivers an event to every configured channel synchronously.
func SendSecurityNotification(db *sql.DB, encKey string, event map[string]any) {
	client := HTTPClient()
	var wg sync.WaitGroup
	for _, d := range PlanNotifications(db, encKey, event) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.Send(client)
		}()
	}
	wg.Wait()
	log.Debug().Str("event_type", fmt.Sprintf("%v", event["event_type"])).Msg("security notification sent")
}

// DeliverEach sends every delivery concurrently with its own attempt budget.
func DeliverEach(deliveries []Delivery, tries int) []DeliveryResult {
	client := HTTPClient()
	results := make([]DeliveryResult, len(deliveries))
	var wg sync.WaitGroup
	for i, d := range deliveries {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = d.SendTries(client, tries)
		}()
	}
	wg.Wait()
	return results
}

type alertText struct {
	title    string
	plain    string
	msgLines []string
}

func titleCase(s string) string {
	words := strings.Fields(s)
	for i, w := range words {
		if len(w) > 0 {
			words[i] = strings.ToUpper(w[:1]) + strings.ToLower(w[1:])
		}
	}
	return strings.Join(words, " ")
}

func formatAlert(event map[string]any) alertText {
	emoji := "ℹ️"
	switch event["level"] {
	case "error":
		emoji = "🔴"
	case "warning":
		emoji = "⚠️"
	}
	title := fmt.Sprintf("%s Secure Proxy Alert: %s", emoji,
		titleCase(strings.ReplaceAll(fmt.Sprintf("%v", event["event_type"]), "_", " ")))

	var msgLines []string
	msgLines = append(msgLines, fmt.Sprintf("**Message:** %v", event["message"]))
	msgLines = append(msgLines, fmt.Sprintf("**Time:** %v", event["timestamp"]))
	if ip, ok := event["client_ip"]; ok {
		msgLines = append(msgLines, fmt.Sprintf("**Client IP:** %v", ip))
	}
	for k, v := range event {
		if k != "timestamp" && k != "client_ip" && k != "event_type" && k != "message" && k != "level" && k != "category_counts" {
			msgLines = append(msgLines, fmt.Sprintf("**%s:** %v", titleCase(k), v))
		}
	}
	return alertText{title: title, plain: title + "\n\n" + strings.Join(msgLines, "\n"), msgLines: msgLines}
}

// JSONHeader is the shared default header map for JSON webhook deliveries.
var JSONHeader = map[string]string{"Content-Type": "application/json"}

// BuildDeliveries turns settings and an event into one Delivery per configured channel.
func BuildDeliveries(settings map[string]string, event map[string]any) []Delivery {
	txt := formatAlert(event)
	var out []Delivery
	for _, build := range []func(map[string]string, map[string]any, alertText) (Delivery, bool){
		webhookDelivery, gotifyDelivery, teamsDelivery, telegramDelivery, ntfyDelivery,
	} {
		if d, ok := build(settings, event, txt); ok {
			out = append(out, d)
		}
	}
	return out
}

func webhookDelivery(s map[string]string, event map[string]any, _ alertText) (Delivery, bool) {
	u := s["webhook_url"]
	if u == "" {
		return Delivery{}, false
	}
	payload, _ := json.Marshal(event)
	headers := JSONHeader
	if tok := strings.TrimSpace(s["webhook_bearer_token"]); tok != "" {
		headers = map[string]string{"Content-Type": "application/json", "Authorization": "Bearer " + tok}
	}
	return Delivery{Channel: "webhook", URL: u, Body: payload, Headers: headers}, true
}

func gotifyDelivery(s map[string]string, event map[string]any, t alertText) (Delivery, bool) {
	u, tok := s["gotify_url"], s["gotify_token"]
	if u == "" || tok == "" {
		return Delivery{}, false
	}
	if !strings.HasSuffix(u, "/") {
		u += "/"
	}
	prio := 5
	if event["level"] == "error" {
		prio = 8
	}
	payload, _ := json.Marshal(map[string]any{"title": t.title, "message": t.plain, "priority": prio})
	return Delivery{Channel: "gotify", URL: u + "message?token=" + tok, Body: payload, Headers: JSONHeader}, true
}

func teamsDelivery(s map[string]string, event map[string]any, t alertText) (Delivery, bool) {
	u := s["teams_webhook_url"]
	if u == "" {
		return Delivery{}, false
	}
	color := "FFA500"
	if event["level"] == "error" {
		color = "FF0000"
	}
	payload, _ := json.Marshal(map[string]any{
		"@type": "MessageCard", "@context": "http://schema.org/extensions",
		"themeColor": color, "summary": t.title,
		"sections": []map[string]any{{"activityTitle": t.title, "text": t.plain}},
	})
	return Delivery{Channel: "teams", URL: u, Body: payload, Headers: JSONHeader}, true
}

func telegramDelivery(s map[string]string, _ map[string]any, t alertText) (Delivery, bool) {
	tok, chatID := s["telegram_bot_token"], s["telegram_chat_id"]
	if tok == "" || chatID == "" {
		return Delivery{}, false
	}
	payload, _ := json.Marshal(map[string]any{
		"chat_id": chatID, "text": "*" + t.title + "*\n\n" + strings.Join(t.msgLines, "\n"), "parse_mode": "Markdown",
	})
	return Delivery{Channel: "telegram", URL: "https://api.telegram.org/bot" + tok + "/sendMessage", Body: payload, Headers: JSONHeader}, true
}

func ntfyDelivery(s map[string]string, event map[string]any, t alertText) (Delivery, bool) {
	u, topic := s["ntfy_url"], s["ntfy_topic"]
	if u == "" || topic == "" {
		return Delivery{}, false
	}
	if !strings.HasSuffix(u, "/") {
		u += "/"
	}
	prio := "default"
	switch event["level"] {
	case "error":
		prio = "urgent"
	case "warning":
		prio = "high"
	}
	return Delivery{Channel: "ntfy", URL: u + topic, Body: []byte(t.plain),
		Headers: map[string]string{"Title": t.title, "Priority": prio, "Tags": "shield"}}, true
}
