package notify

import (
	"sync"
	"time"
)

// ChannelStatus is one channel's deliveries since the backend started.
type ChannelStatus struct {
	LastAttempt   *time.Time `json:"last_attempt"`
	LastDelivered *time.Time `json:"last_delivered"`
	LastError     string     `json:"last_error,omitempty"`
	LastErrorAt   *time.Time `json:"last_error_at"`
	LastFailed    bool       `json:"last_failed"`
	Delivered     int        `json:"delivered"`
	Failed        int        `json:"failed"`
}

var deliveries = struct {
	sync.Mutex
	since time.Time
	m     map[string]*ChannelStatus
}{since: time.Now(), m: map[string]*ChannelStatus{}}

// DeliveryNow is the clock of RecordDelivery; tests may override it.
var DeliveryNow = time.Now

// RecordDelivery notes one delivery's outcome for its channel.
func RecordDelivery(channel string, delivered bool, reason string) {
	at := DeliveryNow()
	deliveries.Lock()
	defer deliveries.Unlock()
	s := deliveries.m[channel]
	if s == nil {
		s = &ChannelStatus{}
		deliveries.m[channel] = s
	}
	s.LastAttempt = &at
	s.LastFailed = !delivered
	if delivered {
		s.LastDelivered = &at
		s.Delivered++
		return
	}
	s.Failed++
	s.LastError, s.LastErrorAt = reason, &at
}

// DeliveryStatus returns a copy of every channel's status and since when they count.
func DeliveryStatus() (time.Time, map[string]ChannelStatus) {
	deliveries.Lock()
	defer deliveries.Unlock()
	out := make(map[string]ChannelStatus, len(deliveries.m))
	for k, v := range deliveries.m {
		out[k] = *v
	}
	return deliveries.since, out
}

// ResetDeliveryStatus clears delivery history and returns a restore function for tests.
func ResetDeliveryStatus() func() {
	deliveries.Lock()
	prev := deliveries.m
	deliveries.m = map[string]*ChannelStatus{}
	deliveries.Unlock()
	return func() {
		deliveries.Lock()
		deliveries.m = prev
		deliveries.Unlock()
	}
}
