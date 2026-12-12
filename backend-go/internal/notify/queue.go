package notify

import (
	"context"
	"database/sql"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/metrics"
	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/workers"
)

// Queue is a bounded channel for fire-and-forget security notifications.
type Queue chan map[string]any

const (
	flushInterval = 5 * time.Second
	queueSize     = 256
)

// NewQueue creates the notification queue and starts its dispatcher under ctx.
func NewQueue(ctx context.Context, db *sql.DB, encKey string) Queue {
	ticker := time.NewTicker(flushInterval)
	return StartQueue(ctx, db, encKey, time.Now, ticker.C, ticker.Stop)
}

// StartQueue is NewQueue with the clock and flush tick injected for deterministic tests.
func StartQueue(ctx context.Context, db *sql.DB, encKey string,
	now func() time.Time, tick <-chan time.Time, stop func()) Queue {
	q := make(Queue, queueSize)
	fan := newFanout()
	lim := NewLimiter(now)
	cache := &settingsCache{
		load: func() (map[string]string, bool) { return SettingsLoad(db, encKey) },
		now:  now,
	}
	workers.Track(func() {
		if stop != nil {
			defer stop()
		}
		metrics.WorkerHeartbeat("notify_queue")
		deliver := func(settings map[string]string, limits Limits, ev map[string]any) {
			for _, d := range BuildDeliveries(settings, ev) {
				if lim.Allow(d.Channel, limits) {
					fan.Submit(d)
				}
			}
		}
		dispatch := func(event map[string]any) {
			settings, ok := cache.get()
			if !ok {
				return
			}
			limits := LimitsFrom(settings)
			if !limits.Wants(event) {
				return
			}
			for _, ev := range lim.Admit(event, limits) {
				deliver(settings, limits, ev)
			}
		}
		flush := func(final bool) {
			var digests []map[string]any
			if final {
				digests = lim.FlushAll()
			} else {
				digests = lim.Expire()
			}
			if len(digests) == 0 && !lim.Holding() {
				return
			}
			settings, ok := cache.get()
			if !ok {
				lim.ForgetHeld()
				return
			}
			limits := LimitsFrom(settings)
			for _, ev := range digests {
				deliver(settings, limits, ev)
			}
			for channel, count := range lim.Notices(limits, final) {
				for _, d := range BuildDeliveries(settings, HeldNotice(count, now())) {
					if d.Channel == channel {
						fan.Submit(d)
					}
				}
			}
		}
		drain := func(limit int) {
			for i := 0; limit < 0 || i < limit; i++ {
				select {
				case event := <-q:
					dispatch(event)
				default:
					return
				}
			}
		}
		for {
			select {
			case <-ctx.Done():
				drain(-1)
				flush(true)
				fan.close()
				log.Info().Msg("notification queue drained")
				return
			case event := <-q:
				dispatch(event)
				metrics.WorkerHeartbeat("notify_queue")
			case <-tick:
				drain(queueSize)
				flush(false)
				metrics.WorkerHeartbeat("notify_queue")
			}
		}
	})
	return q
}
