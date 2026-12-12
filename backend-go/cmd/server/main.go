// Command server is the Go entry-point for the Secure Proxy Manager backend.
package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/pprof"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/gorilla/websocket"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/auth"
	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/config"
	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/database"
	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/handlers"
	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/logforward"
	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/metrics"
	appMW "github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/middleware"
	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/notify"
	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/proxycfg"
	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/sources"
	ws "github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/websocket"
	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/workers"
)

func main() {
	if err := run(); err != nil {
		log.Fatal().Err(err).Msg("application failed")
	}
}

// wsTokenFromSubprotocol extracts the one-time auth token from the
// Sec-WebSocket-Protocol header. The client sends it as the subprotocol value
// "spm-ws-token.<hex-token>", keeping it out of the URL query string (and
// therefore out of server access logs, browser history, and Referer headers).
func wsTokenFromSubprotocol(req *http.Request) string {
	for _, proto := range websocket.Subprotocols(req) {
		const prefix = "spm-ws-token."
		if strings.HasPrefix(proto, prefix) {
			return proto[len(prefix):]
		}
	}
	return ""
}

func run() error {
	if len(os.Args) > 1 && os.Args[1] == "-healthcheck" {
		healthcheck() // exits
	}

	// ── logging ──────────────────────────────────────────────────────────────
	zerolog.TimeFieldFormat = time.RFC3339
	if os.Getenv("LOG_FORMAT") == "pretty" {
		log.Logger = log.Output(zerolog.ConsoleWriter{Out: os.Stdout, TimeFormat: time.RFC3339})
	}

	// ── config ───────────────────────────────────────────────────────────────
	cfg := config.Load()
	log.Info().Str("version", config.AppVersion).Msg("secure-proxy-manager backend starting")

	// ── database ─────────────────────────────────────────────────────────────
	db, err := database.Open(cfg.DatabasePath)
	if err != nil {
		return err
	}
	defer db.Close()

	adminHash, err := auth.HashPassword(cfg.AdminPassword)
	if err != nil {
		return err
	}
	if err := database.Init(db, cfg.AdminUsername, adminHash); err != nil {
		return err
	}

	// Reconcile the exported /config lists against the database before serving.
	//
	// The export is otherwise only a side effect of a mutation, performed by a
	// detached goroutine AFTER the handler has already returned 200. A crash in
	// that window — SIGKILL, OOM, host reboot, a container recreate — leaves the
	// row committed and the exported file stale, and nothing ever compares them
	// again: the UI lists the entry as blocked, Squid never blocks it, and the
	// divergence persists until the same list is mutated again or the (optional)
	// auto-refresh worker happens to fire. For a product whose function is
	// blocking, that is a silent, indefinite fail-open on the primary control.
	//
	// Fatal rather than a warning: if /config is unwritable the proxy would be
	// enforcing rules that no longer match the database, and refusing to start is
	// the only outcome that cannot be mistaken for working.
	if err := database.StartupStep("export_blacklists", func() error {
		return database.ExportBlacklistsToFiles(db, cfg.ConfigDir)
	}); err != nil {
		return fmt.Errorf("startup blacklist export to %s: %w", cfg.ConfigDir, err)
	}
	log.Info().Str("config_dir", cfg.ConfigDir).Msg("blacklists exported at startup (db → /config reconciled)")
	// The same reconciliation for the two list settings the proxy reads from
	// files (blocked file types, cache bypass domains): a value the database
	// gained without a save (a seeded default) reaches the proxy too.
	_ = database.StartupStep("sync_list_artefacts", func() error {
		handlers.NewSettingsHandlers(db, cfg).SyncListArtefacts()
		return nil
	})
	// And for the proxy password file, which follows the stored proxy login
	// settings: a restored database, a changed credential or an upgrade from
	// a version that did not write the file reaches the proxy here.
	_ = database.StartupStep("sync_proxy_users", func() error {
		handlers.NewSettingsHandlers(db, cfg).SyncProxyUsersAtStartup()
		return nil
	})
	// And for the proxy's LDAP login files: an upgrade, a restore or a
	// changed key reaches the proxy here.
	_ = database.StartupStep("sync_proxy_ldap", func() error {
		handlers.NewSettingsHandlers(db, cfg).SyncProxyLDAPAtStartup()
		return nil
	})
	// And for the upstream proxy's files, in the proxy-secrets volume: an
	// upgrade, a restore or a changed key reaches the proxy here.
	_ = database.StartupStep("sync_upstream_proxy", func() error {
		handlers.NewSettingsHandlers(db, cfg).SyncUpstreamProxyAtStartup()
		return nil
	})

	// Load bcrypt hash from DB so auth uses it instead of plaintext env-var.
	var dbHash string
	if err := db.QueryRow("SELECT password FROM users WHERE username = ?", cfg.AdminUsername).Scan(&dbHash); err == nil && dbHash != "" {
		cfg.AdminPasswordHash = dbHash
	}

	// ── services ─────────────────────────────────────────────────────────────
	authSvc := auth.NewService(cfg, db)
	hub := ws.NewHub()

	// ── background workers ───────────────────────────────────────────────────
	workerCtx, workerCancel := context.WithCancel(context.Background())
	defer workerCancel()

	// The notification queue is a worker like the six below: cancelled by the
	// same context and covered by the same drain, so shutdown does not silently
	// discard queued security alerts (SECURE-CONC-01).
	notifyQ := notify.NewQueue(workerCtx, db, cfg.EncryptionKey)
	// Log forwarding to a syslog server or SIEM: fed by the log tailer and the
	// audit log, configured in the settings and re-read every 10 seconds.
	forwarder := logforward.New(func() logforward.Config { return logforward.LoadConfig(db) }, logforward.QueueCapacity)
	logforward.SetDefault(forwarder)
	database.SetAuditHook(logforward.Audit)
	go forwarder.Run(workerCtx)
	workers.StartLogTailer(workerCtx, db, cfg.LogPath, filepath.Dir(cfg.DatabasePath), hub)
	workers.StartDNSTailer(workerCtx, db, cfg.DNSLogPath, filepath.Dir(cfg.DatabasePath), hub)
	workers.StartLogRetention(workerCtx, db)
	// The full integrity check; Init ran only quick_check (integrity.go).
	workers.StartIntegrityCheck(workerCtx, cfg.DatabasePath)
	workers.StartBlacklistRefresh(workerCtx, db, cfg.ConfigDir)
	workers.StartEgressProviderRefresh(workerCtx, db, cfg.ConfigDir)
	// Owns the blacklist export: coalesces concurrent requests, is bound to the
	// worker context so shutdown can stop it, and reports failure as a metric
	// (SECURE-CONC-03, SECURE-ERR-05).
	workers.StartExporter(workerCtx, db, cfg.ConfigDir)
	// Brings a restarted WAF back to the stored heuristic configuration; without
	// it a WAF restart silently reverted every toggle to the compose default
	// while the UI kept showing the operator's choice (SECURE-CONF-02).
	workers.StartWAFReconciler(workerCtx, db, cfg.WAFURL,
		workers.WAFAuth{Token: cfg.AlertToken, User: cfg.WAFServiceUser, Pass: cfg.WAFServicePass})
	// The workers' own events (the proxy down and back, a blocklist feed that
	// failed, a new version) go to the same queue as the security alerts;
	// a full queue drops the event rather than stall the worker.
	workers.SetAlertSink(func(event map[string]any) {
		select {
		case notifyQ <- event:
		default:
			metrics.NotificationDropped()
			log.Warn().Interface("event_type", event["event_type"]).Msg("alert queue full; event dropped")
		}
	})
	workers.StartProxyWatch(workerCtx, proxyURLHost(cfg.ProxyURL), func(ctx context.Context) bool { return proxycfg.ProbeProxy(ctx, cfg.ProxyURL) })
	// Reads the WAF's client signals as trajectories (internal/trajectory).
	workers.StartTrajectoryWatch(workerCtx, db)
	workers.StartUpdateChecker(workerCtx, "", cfg.UpdateCheck)
	workers.CheckSquidCVEs()

	// ── router ───────────────────────────────────────────────────────────────
	r := chi.NewRouter()
	r.Use(middleware.Recoverer)
	r.Use(appMW.RequestID)
	r.Use(appMW.Metrics)   // RED metrics per route (records after routing)
	r.Use(appMW.AccessLog) // one structured log line per request
	r.Use(appMW.CORS(cfg))
	r.Use(appMW.SessionCSRF(cfg)) // before any handler: a cookie alone never changes state from another site
	r.Use(appMW.SecurityHeaders)
	r.Use(appMW.APIVersion)
	r.Use(appMW.GlobalRateLimit(20, 60, appMW.InternalServiceRequest(cfg.AlertToken))) // 20 req/s sustained, 60 burst per IP; the WAF's service calls apart
	r.Use(appMW.MaxBodySize(55 * 1024 * 1024))                                         // 55MB max (for large blacklist imports)

	authMW := appMW.Auth(authSvc)

	// Without a dedicated token the WAF has to authenticate to
	// /api/internal/alert with the admin credential, which means the container
	// that parses attacker-controlled bodies holds full control of the
	// management API (SECURE-AUTH-02). We keep accepting it so an upgrade does
	// not silently stop delivering alerts, but say so once, loudly.
	if cfg.AlertToken == "" {
		log.Warn().Msg("no service token: INTERNAL_ALERT_TOKEN is not set and the service-token volume is not mounted at " +
			config.DefaultServiceTokenFile + ", so WAF block alerts are dropped and the WAF management API (stats, category " +
			"and heuristic toggles) refuses the backend. Mount the volume as the shipped compose files do, or set " +
			"INTERNAL_ALERT_TOKEN (openssl rand -hex 32) on both the backend and the waf service.")
	}

	// Register handler groups.
	handlers.NewAuthHandlers(database.NewAuthStore(db), authSvc, cfg, notifyQ, hub).Register(r)
	handlers.NewClientSetupHandlers(db, cfg).Register(r)
	// The stack's own addresses (loopback, the subnets the backend shares
	// with the proxy): not clients, so no client count includes them.
	classifier := sources.NewClassifier(cfg.ProxyHost, proxyURLHost(cfg.ProxyURL))
	go classifier.Run(workerCtx)
	// The live feed marks each row's source the way GET /api/logs does.
	workers.SetLiveSourceClassifier(func(ip string) (bool, string) { return classifier.Snapshot().Classify(ip) })
	internalSources := handlers.NewInternalSources(db, classifier)
	handlers.NewLogHandlers(db).WithSources(internalSources).Register(r, authMW)
	handlers.NewSettingsHandlers(db, cfg).Register(r, authMW)
	handlers.NewBlacklistHandlers(db, cfg).Register(r, authMW)
	handlers.NewSecurityHandlers(db, authSvc, cfg, notifyQ).Register(r, authMW)
	handlers.NewMaintenanceHandlers(db, cfg).Register(r, authMW)
	handlers.NewAnalyticsHandlers(db, cfg).WithSysInfo(handlers.WorkerSysInfo{}).WithSources(internalSources).Register(r, authMW)
	handlers.NewDatabaseHandlers(db).Register(r, authMW)
	handlers.NewDNSDetectHandlers(db).Register(r, authMW)
	handlers.NewEgressProviderHandlers(db, cfg).Register(r, authMW)
	handlers.NewWAFPolicyHandlers(db, cfg).Register(r, authMW)
	handlers.NewTrajectoryHandlers(db).Register(r, authMW)
	handlers.NewTokenHandlers(db).Register(r, authMW)
	handlers.NewLogForwardHandlers(db).Register(r, authMW)
	handlers.NewSnapshotHandlers(db, cfg).Register(r, authMW)
	handlers.RegisterAPIDocs(r, authMW)

	// ── Prometheus metrics (internal network only; not proxied by nginx) ──────
	metrics.SetBuildInfo(config.AppVersion)
	metrics.RegisterDBStats(db)
	metrics.RegisterCacheStore(handlers.CacheStoreReader(cfg.ConfigDir))
	r.Handle("/metrics", metrics.Handler())

	mountPprof(r, authMW)

	mountWebSocket(r, cfg, authSvc, hub)

	// ── HTTP server ───────────────────────────────────────────────────────────
	addr := ":" + cfg.Port
	srv := &http.Server{
		Addr:         addr,
		Handler:      r,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 60 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	log.Info().Str("addr", addr).Msg("HTTP server starting")

	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			// In test mode we might not want to fatal.
			// We'll just log error.
			log.Error().Err(err).Msg("server error")
		}
	}()

	// ── graceful shutdown ────────────────────────────────────────────────────
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, os.Interrupt, syscall.SIGTERM)

	// Allow for automated testing shutdown
	if os.Getenv("TEST_MODE") == "true" {
		time.Sleep(500 * time.Millisecond)
		log.Info().Msg("test mode: auto-shutting down")
		quit <- syscall.SIGTERM
	}

	<-quit
	log.Info().Msg("shutdown signal received")

	shutdown(srv, workerCancel, hub)

	log.Info().Msg("shutdown complete")
	return nil
}

// healthcheck is the Docker HEALTHCHECK entry point (distroless has no curl). It
// exits the process: 0 when the backend is ready, 1 otherwise.
func healthcheck() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "5000"
	}
	// Strict parsing to prevent SSRF path manipulation via port var (G704 fix)
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum <= 0 || portNum > 65535 {
		os.Exit(1)
	}
	// Probe readiness (DB reachable), not just liveness, so a wedged DB makes
	// the container report unhealthy instead of falsely healthy.
	// #nosec G107 -- localhost readiness probe; portNum is a validated
	// 1-65535 int (checked above) and the URL is not user input.
	resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/readyz", portNum))
	if err != nil || resp.StatusCode != 200 {
		os.Exit(1)
	}
	os.Exit(0)
}

// mountPprof serves the runtime profiles behind the auth middleware.
func mountPprof(r chi.Router, authMW func(http.Handler) http.Handler) {
	r.Route("/debug/pprof", func(pr chi.Router) {
		pr.Use(authMW)
		pr.HandleFunc("/", pprof.Index)
		pr.HandleFunc("/cmdline", pprof.Cmdline)
		pr.HandleFunc("/profile", pprof.Profile)
		pr.HandleFunc("/symbol", pprof.Symbol)
		pr.HandleFunc("/trace", pprof.Trace)
		pr.Handle("/goroutine", pprof.Handler("goroutine"))
		pr.Handle("/heap", pprof.Handler("heap"))
		pr.Handle("/allocs", pprof.Handler("allocs"))
		pr.Handle("/block", pprof.Handler("block"))
		pr.Handle("/mutex", pprof.Handler("mutex"))
		pr.Handle("/threadcreate", pprof.Handler("threadcreate"))
	})
}

// wsSubprotocol is the fixed subprotocol the log feed selects. A browser that
// offers subprotocols fails the handshake unless the server selects one of
// them (WHATWG WebSocket: the response's Sec-WebSocket-Protocol must be one of
// the offered values), so selecting none closed every browser connection.
// The client offers this value next to "spm-ws-token.<token>"; the server
// selects this one, so the token is never echoed back.
const wsSubprotocol = "spm.v1"

// mountWebSocket registers the log feed. The token travels as a second
// offered subprotocol and is read by wsTokenFromSubprotocol.
func mountWebSocket(r chi.Router, cfg *config.Config, authSvc *auth.Service, hub *ws.Hub) {
	wsAllowed := make(map[string]struct{}, len(cfg.CORSAllowedOrigins))
	for _, o := range cfg.CORSAllowedOrigins {
		wsAllowed[o] = struct{}{}
	}
	upgrader := websocket.Upgrader{
		// gorilla selects the first of these that the client offered.
		Subprotocols: []string{wsSubprotocol},
		CheckOrigin: func(r *http.Request) bool {
			origin := r.Header.Get("Origin")
			if origin == "" {
				return true // non-browser clients (curl, etc.)
			}
			if _, ok := wsAllowed[origin]; ok {
				return true
			}
			// Allow WebSocket from the same host the page was served from. Compare
			// HOSTNAMES (port-tolerant): the browser Origin carries the public port
			// (e.g. https://192.168.122.107:8443) but nginx forwards Host as $host
			// without the port, so an exact "scheme+host" match would wrongly fail
			// for IP-based access where CORS_ALLOWED_ORIGINS lists only localhost.
			if r.Host != "" {
				if ou, err := url.Parse(origin); err == nil && ou.Hostname() != "" {
					rh := r.Host
					if h, _, e := net.SplitHostPort(rh); e == nil {
						rh = h
					}
					if ou.Hostname() == rh {
						return true
					}
				}
			}
			return false
		},
		ReadBufferSize:  1024,
		WriteBufferSize: 1024,
	}

	r.With(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			token := wsTokenFromSubprotocol(req)
			if token == "" {
				http.Error(w, "missing token", http.StatusUnauthorized)
				return
			}
			username, ok := authSvc.ValidateWSToken(token)
			if !ok {
				http.Error(w, "invalid or expired token", http.StatusUnauthorized)
				return
			}
			if err := authSvc.AdminAllowed(req, username); err != nil {
				http.Error(w, err.Error(), http.StatusUnauthorized)
				return
			}
			next.ServeHTTP(w, req)
		})
	}).Get("/api/ws/logs", func(w http.ResponseWriter, req *http.Request) {
		// The one-time token arrives as an offered subprotocol and is checked by
		// the middleware above; the upgrader selects wsSubprotocol. Selecting
		// none, as this used to, is accepted by non-browser clients and
		// rejected by every browser ("Sent non-empty Sec-WebSocket-Protocol
		// header but no response was received"), so the live log feed never
		// connected in the UI.
		conn, err := upgrader.Upgrade(w, req, nil)
		if err != nil {
			log.Warn().Err(err).Msg("websocket upgrade failed")
			return
		}
		hub.Register(conn)
	})
}

// shutdown stops the server and the workers in the order that loses nothing.
func shutdown(srv *http.Server, workerCancel context.CancelFunc, hub *ws.Hub) {
	// Drain the HTTP server FIRST, so in-flight requests finish while the
	// workers they may depend on are still running. Cancelling the workers
	// first — as this did — meant a request still being served for up to five
	// more seconds ran against stopped workers (SECURE-CONC-02).
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		log.Error().Err(err).Msg("shutdown error")
	}

	// Then stop the workers and actually WAIT for them. workerCancel only
	// closes a channel; without the wait the process could exit with a tailer
	// holding a read-but-uncommitted batch, losing it with no record.
	workerCancel()
	drained := make(chan struct{})
	go func() { workers.Wait(); close(drained) }()
	select {
	case <-drained:
		log.Info().Msg("background workers drained")
	case <-time.After(5 * time.Second):
		log.Warn().Msg("background workers did not drain within 5s; exiting anyway")
	}

	// The tailers were the hub's producers; with them stopped, stop the hub and
	// disconnect the WebSocket clients, which the HTTP server's Shutdown does not
	// touch (a hijacked connection is no longer its own).
	hub.Close()
}

// proxyURLHost is the host of PROXY_URL, the address the backend reaches the
// proxy at; empty when the URL does not parse.
func proxyURLHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}
