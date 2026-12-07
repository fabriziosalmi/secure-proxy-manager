// Package runtime encapsulates the WAF server's mutable operational state:
// fail-open mode, per-IP block rate tracker (tar-pit), bounded backend alert
// queue with delivery metrics, and ICAP ISTag epoch versioning.
package runtime

import (
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const (
	DefaultNotifyQueueSize = 64
	DefaultTarPitDelay     = 10 * time.Second
	maxBlockTrackerEntries = 10000
	blockWindow            = 60 * time.Second
)

// Server holds the WAF's runtime state that was previously spread across
// package-level globals in package main.
type Server struct {
	// FailOpen controls behaviour when a REQMOD handler panics or the body
	// inspection budget is exceeded. Default is false (fail-closed).
	FailOpen bool

	// TarPitDelay is the sleep applied to repeat offenders (>3 blocks/min).
	TarPitDelay time.Duration

	trackerMu      sync.Mutex
	ipBlockTracker map[string][]time.Time

	// Bounded notification channel and counters for backend alert delivery.
	NotifyChan    chan map[string]interface{}
	NotifyDropped atomic.Int64
	NotifyPending atomic.Int64
	NotifyFailed  map[string]*atomic.Int64
	NotifyClient  *http.Client

	// ICAP ISTag (RFC 3507 §4.7): digest of rules + atomic runtime epoch.
	istagMu    sync.RWMutex
	istagBase  string
	istagEpoch atomic.Uint64
}

// NewServer initializes a Server with production defaults.
func NewServer() *Server {
	return &Server{
		FailOpen:       false,
		TarPitDelay:    DefaultTarPitDelay,
		ipBlockTracker: make(map[string][]time.Time),
		NotifyChan:     make(chan map[string]interface{}, DefaultNotifyQueueSize),
		NotifyFailed: map[string]*atomic.Int64{
			"network":       new(atomic.Int64),
			"rejected":      new(atomic.Int64),
			"server_error":  new(atomic.Int64),
			"no_credential": new(atomic.Int64),
			"rate_limited":  new(atomic.Int64),
		},
		NotifyClient: &http.Client{
			Timeout: 3 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        10,
				MaxIdleConnsPerHost: 5,
				IdleConnTimeout:     60 * time.Second,
			},
		},
	}
}

// SetISTagBase sets the rule-digest prefix of the ISTag.
func (s *Server) SetISTagBase(base string) {
	s.istagMu.Lock()
	s.istagBase = base
	s.istagMu.Unlock()
}

// ISTagBase returns the current rule-digest prefix of the ISTag.
func (s *Server) ISTagBase() string {
	s.istagMu.RLock()
	defer s.istagMu.RUnlock()
	return s.istagBase
}

// BumpISTag increments the runtime epoch so Squid drops cached ICAP verdicts.
func (s *Server) BumpISTag() {
	s.istagEpoch.Add(1)
}

// CurrentISTag returns the quoted ISTag for the current effective ruleset.
func (s *Server) CurrentISTag() string {
	return `"` + s.ISTagBase() + "-" + strconv.FormatUint(s.istagEpoch.Load(), 36) + `"`
}

// EnqueueAlert submits an alert non-blockingly, incrementing NotifyDropped on overflow.
func (s *Server) EnqueueAlert(alertData map[string]interface{}) {
	s.NotifyPending.Add(1)
	select {
	case s.NotifyChan <- alertData:
	default:
		s.NotifyPending.Add(-1)
		s.NotifyDropped.Add(1)
	}
}

// RunNotifyWorker delivers queued alerts via deliver until stop is closed.
func (s *Server) RunNotifyWorker(stop <-chan struct{}, deliver func(map[string]interface{})) {
	for {
		select {
		case <-stop:
			return
		case data := <-s.NotifyChan:
			deliver(data)
			s.NotifyPending.Add(-1)
		}
	}
}

// DrainPendingAlerts waits until every queued alert has been delivered or until
// timeout elapses; it reports whether the queue emptied.
func (s *Server) DrainPendingAlerts(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for s.NotifyPending.Load() > 0 {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(10 * time.Millisecond)
	}
	return true
}

// RecordBlock records a block event for clientIP and returns the count of
// blocks for that IP within the last 60 seconds.
func (s *Server) RecordBlock(clientIP string, now time.Time) int {
	s.trackerMu.Lock()
	defer s.trackerMu.Unlock()

	var validBlocks []time.Time
	for _, t := range s.ipBlockTracker[clientIP] {
		if now.Sub(t) < blockWindow {
			validBlocks = append(validBlocks, t)
		}
	}
	validBlocks = append(validBlocks, now)

	if len(s.ipBlockTracker) > maxBlockTrackerEntries {
		for ip := range s.ipBlockTracker {
			if ip != clientIP {
				delete(s.ipBlockTracker, ip)
				break
			}
		}
	}

	s.ipBlockTracker[clientIP] = validBlocks
	return len(validBlocks)
}

// CleanupBlockTracker prunes stale entries from ipBlockTracker.
func (s *Server) CleanupBlockTracker(now time.Time) {
	s.trackerMu.Lock()
	defer s.trackerMu.Unlock()

	for ip, times := range s.ipBlockTracker {
		var valid []time.Time
		for _, t := range times {
			if now.Sub(t) < blockWindow {
				valid = append(valid, t)
			}
		}
		if len(valid) == 0 {
			delete(s.ipBlockTracker, ip)
		} else {
			s.ipBlockTracker[ip] = valid
		}
	}
}

// SwapBlockTrackerEntry replaces an IP's block timestamps and returns a restore
// function for tests.
func (s *Server) SwapBlockTrackerEntry(clientIP string, seeded []time.Time) func() {
	s.trackerMu.Lock()
	prev, had := s.ipBlockTracker[clientIP]
	s.ipBlockTracker[clientIP] = seeded
	s.trackerMu.Unlock()
	return func() {
		s.trackerMu.Lock()
		if had {
			s.ipBlockTracker[clientIP] = prev
		} else {
			delete(s.ipBlockTracker, clientIP)
		}
		s.trackerMu.Unlock()
	}
}
