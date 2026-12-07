package notify

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/metrics"
)

// Notification limits.
//
// The queue's dispatcher applies:
//  1. Grouping per (event_type, client_ip) over a configurable window, emitting
//     the first event immediately and a single digest when the window ends.
//  2. A per-channel rolling hourly cap (notify_max_per_hour), holding excess
//     deliveries and emitting a single summary notice once capacity frees up.
//
// State is in-memory and owned by the dispatcher goroutine (no lock needed).

const (
	SettingGroupWindow        = "notify_group_window_minutes"
	SettingMaxPerHour         = "notify_max_per_hour"
	SettingNotifyWAFBlock     = "notify_waf_block"
	SettingNotifyLoginFailure = "notify_login_failure"
	SettingNotifySystem       = "notify_system"
	SettingNotifyTrajectory   = "notify_waf_trajectory"
	SettingMinLevel           = "notify_min_level"

	defaultGroupWindowMinutes = 10
	defaultMaxPerHour         = 20
	MaxGroupWindowMinutes     = 1440
	MaxMaxPerHour             = 1000
)

var digitsRE = regexp.MustCompile(`^[0-9]+$`)

// AlertLevels orders the levels an event carries. An event with no level, or
// one not listed, counts as info.
var AlertLevels = map[string]int{"info": 0, "warning": 1, "error": 2}

var levelName = []string{"info", "warning", "error"}

// EventTypeSwitch maps event types to the setting key that toggles them.
var EventTypeSwitch = map[string]string{
	"waf_block":                SettingNotifyWAFBlock,
	"login_failure":            SettingNotifyLoginFailure,
	"proxy_down":               SettingNotifySystem,
	"proxy_up":                 SettingNotifySystem,
	"blocklist_refresh_failed": SettingNotifySystem,
	"update_available":         SettingNotifySystem,
	"waf_trajectory":           SettingNotifyTrajectory,
}

const (
	MaxNotifyGroups     = 10000
	maxGroupCategories  = 32
	digestTopCategories = 3
)

// Limits are the notification limits in force, read from settings on each event.
type Limits struct {
	window     time.Duration
	maxPerHour int
	off        map[string]bool
	minLevel   int
}

// ParseBoundedInt reads a whole number in [lo, hi], or reports false.
func ParseBoundedInt(v string, lo, hi int) (int, bool) {
	if !digitsRE.MatchString(v) {
		return 0, false
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		return 0, false
	}
	return n, true
}

// LimitsFrom reads the limits from the notification settings, falling back to
// defaults for missing or out-of-range values.
func LimitsFrom(settings map[string]string) Limits {
	l := Limits{
		window:     defaultGroupWindowMinutes * time.Minute,
		maxPerHour: defaultMaxPerHour,
		off:        map[string]bool{},
	}
	if n, ok := ParseBoundedInt(settings[SettingGroupWindow], 1, MaxGroupWindowMinutes); ok {
		l.window = time.Duration(n) * time.Minute
	}
	if n, ok := ParseBoundedInt(settings[SettingMaxPerHour], 1, MaxMaxPerHour); ok {
		l.maxPerHour = n
	}
	for eventType, key := range EventTypeSwitch {
		if settings[key] == "false" {
			l.off[eventType] = true
		}
	}
	l.minLevel = AlertLevels[settings[SettingMinLevel]]
	return l
}

// Window returns the configured grouping window duration.
func (l Limits) Window() time.Duration { return l.window }

// MaxPerHour returns the configured per-channel hourly cap.
func (l Limits) MaxPerHour() int { return l.maxPerHour }

// Wants reports whether the operator asked for this event at all: its type is
// not switched off and its level reaches the minimum.
func (l Limits) Wants(event map[string]any) bool {
	if l.off[EventString(event, "event_type")] {
		return false
	}
	return AlertLevels[EventString(event, "level")] >= l.minLevel
}

// EventString is an event field as text, empty when absent.
func EventString(event map[string]any, key string) string {
	v, ok := event[key]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

type alertGroup struct {
	eventType  string
	clientIP   string
	overflow   bool
	opened     time.Time
	closes     time.Time
	held       int
	level      int
	categories map[string]int
}

// ChannelBudget tracks one channel's deliveries in the last hour.
type ChannelBudget struct {
	Sent []time.Time
	Held int
}

// Limiter applies grouping and per-channel caps for the dispatcher goroutine.
type Limiter struct {
	now      func() time.Time
	groups   map[string]*alertGroup
	channels map[string]*ChannelBudget
}

// NewLimiter creates a Limiter using the provided clock.
func NewLimiter(now func() time.Time) *Limiter {
	return &Limiter{now: now, groups: map[string]*alertGroup{}, channels: map[string]*ChannelBudget{}}
}

func groupKey(eventType, clientIP string) string { return eventType + "\x00" + clientIP }

// Admit takes one event the operator wants and returns what to deliver now.
func (n *Limiter) Admit(event map[string]any, l Limits) []map[string]any {
	now := n.now()
	eventType, clientIP := EventString(event, "event_type"), EventString(event, "client_ip")
	if EventTypeSwitch[eventType] == SettingNotifySystem {
		return []map[string]any{event}
	}
	key := groupKey(eventType, clientIP)
	out := n.closeIfDue(key, now, nil)
	overflow := false
	if _, open := n.groups[key]; !open && len(n.groups) >= MaxNotifyGroups {
		if _, known := EventTypeSwitch[eventType]; !known {
			eventType = "other"
		}
		key, overflow = groupKey(eventType, "\x00overflow"), true
		out = n.closeIfDue(key, now, out)
	}
	g, open := n.groups[key]
	if !open {
		g = &alertGroup{eventType: eventType, overflow: overflow, opened: now, closes: now.Add(l.window), categories: map[string]int{}}
		if !overflow {
			g.clientIP = clientIP
		}
		n.groups[key] = g
		return append(out, event)
	}
	g.count(event)
	metrics.NotificationHeld("grouped", metrics.HeldAllChannels)
	return out
}

func (n *Limiter) closeIfDue(key string, now time.Time, out []map[string]any) []map[string]any {
	g, ok := n.groups[key]
	if !ok || now.Before(g.closes) {
		return out
	}
	if g.held > 0 {
		out = append(out, g.digest(now))
	}
	delete(n.groups, key)
	return out
}

func (g *alertGroup) count(event map[string]any) {
	g.held++
	if lvl := AlertLevels[EventString(event, "level")]; lvl > g.level {
		g.level = lvl
	}
	if g.eventType != "waf_block" {
		return
	}
	cat := EventString(event, "category")
	if cat == "" {
		cat = "UNKNOWN"
	}
	if _, seen := g.categories[cat]; !seen && len(g.categories) >= maxGroupCategories {
		cat = "other"
	}
	g.categories[cat]++
}

// Expire returns the digests of groups whose window has closed and forgets them.
func (n *Limiter) Expire() []map[string]any {
	now := n.now()
	var out []map[string]any
	for _, key := range n.sortedGroupKeys() {
		out = n.closeIfDue(key, now, out)
	}
	return out
}

// FlushAll returns the digest of every group holding events and forgets all groups.
func (n *Limiter) FlushAll() []map[string]any {
	now := n.now()
	var out []map[string]any
	for _, key := range n.sortedGroupKeys() {
		if g := n.groups[key]; g.held > 0 {
			out = append(out, g.digest(now))
		}
	}
	n.groups = map[string]*alertGroup{}
	return out
}

func (n *Limiter) sortedGroupKeys() []string {
	keys := make([]string, 0, len(n.groups))
	for k := range n.groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Allow reports whether one delivery may go to channel now, recording it if so.
func (n *Limiter) Allow(channel string, l Limits) bool {
	now := n.now()
	b := n.Budget(channel, now)
	if b.Held == 0 && len(b.Sent) < l.maxPerHour {
		b.Sent = append(b.Sent, now)
		return true
	}
	b.Held++
	metrics.NotificationHeld("cap", channel)
	return false
}

// Budget returns channel's budget with deliveries older than an hour removed.
func (n *Limiter) Budget(channel string, now time.Time) *ChannelBudget {
	b, ok := n.channels[channel]
	if !ok {
		b = &ChannelBudget{}
		n.channels[channel] = b
	}
	cutoff := now.Add(-time.Hour)
	i := 0
	for i < len(b.Sent) && !b.Sent[i].After(cutoff) {
		i++
	}
	b.Sent = b.Sent[i:]
	return b
}

// Notices returns, by channel, the count of deliveries held back on each channel
// that may send again (or all holding channels when final is true).
func (n *Limiter) Notices(l Limits, final bool) map[string]int {
	now := n.now()
	out := map[string]int{}
	for channel := range n.channels {
		b := n.Budget(channel, now)
		if b.Held == 0 || (!final && len(b.Sent) >= l.maxPerHour) {
			continue
		}
		out[channel] = b.Held
		b.Held = 0
		b.Sent = append(b.Sent, now)
	}
	return out
}

// Holding reports whether any channel holds deliveries back.
func (n *Limiter) Holding() bool {
	for _, b := range n.channels {
		if b.Held > 0 {
			return true
		}
	}
	return false
}

// GroupCount returns the number of currently tracked alert groups.
func (n *Limiter) GroupCount() int { return len(n.groups) }

// ForgetHeld drops held-back counts when alerts are switched off.
func (n *Limiter) ForgetHeld() {
	for _, b := range n.channels {
		b.Held = 0
	}
}

func (g *alertGroup) digest(now time.Time) map[string]any {
	window := g.closes.Sub(g.opened)
	span := now.Sub(g.opened)
	if span > window {
		span = window
	}
	minutes := int(math.Ceil(span.Minutes()))
	if minutes < 1 {
		minutes = 1
	}
	from := "from " + g.clientIP
	switch {
	case g.overflow:
		from = "from other addresses"
	case g.clientIP == "":
		from = "from an unknown address"
	}
	period := fmt.Sprintf("in the last %d minutes", minutes)
	if minutes == 1 {
		period = "in the last minute"
	}
	var msg string
	switch g.eventType {
	case "waf_block":
		msg = fmt.Sprintf("WAF blocked %d more %s %s %s: %s",
			g.held, plural(g.held, "request", "requests"), from, period, categorySummary(g.categories))
	case "login_failure":
		msg = fmt.Sprintf("%d more failed %s %s %s", g.held, plural(g.held, "sign-in", "sign-ins"), from, period)
	default:
		msg = fmt.Sprintf("%d more %s %s %s %s", g.held, g.eventType, plural(g.held, "alert", "alerts"), from, period)
	}
	ev := map[string]any{
		"timestamp":      now.Format(time.RFC3339),
		"event_type":     g.eventType + "_digest",
		"message":        msg,
		"level":          levelName[g.level],
		"count":          g.held,
		"window_minutes": minutes,
	}
	if !g.overflow && g.clientIP != "" {
		ev["client_ip"] = g.clientIP
	}
	if len(g.categories) > 0 {
		counts := make(map[string]int, len(g.categories))
		for k, v := range g.categories {
			counts[k] = v
		}
		ev["category_counts"] = counts
	}
	return ev
}

func categorySummary(counts map[string]int) string {
	type kv struct {
		name string
		n    int
	}
	list := make([]kv, 0, len(counts))
	for k, v := range counts {
		list = append(list, kv{k, v})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].n != list[j].n {
			return list[i].n > list[j].n
		}
		return list[i].name < list[j].name
	})
	var parts []string
	rest := 0
	for i, c := range list {
		if i < digestTopCategories || len(list) == digestTopCategories+1 {
			parts = append(parts, fmt.Sprintf("%s %d", c.name, c.n))
			continue
		}
		rest += c.n
	}
	if rest > 0 {
		parts = append(parts, fmt.Sprintf("other %d", rest))
	}
	return strings.Join(parts, ", ")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// HeldNotice is the event that reports a channel's held-back deliveries.
func HeldNotice(count int, now time.Time) map[string]any {
	return map[string]any{
		"timestamp":  now.Format(time.RFC3339),
		"event_type": "alerts_held_back",
		"message":    fmt.Sprintf("%d %s held back in the last hour; see Analytics and the Audit log", count, plural(count, "alert", "alerts")),
		"level":      "warning",
		"count":      count,
	}
}
