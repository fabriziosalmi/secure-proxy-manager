package handlers

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog/log"

	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/config"
	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/database"
	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/listentry"
	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/models"
	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/netguard"
	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/validate"
	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/workers"
)

type BlacklistHandlers struct {
	db  *sql.DB
	cfg *config.Config
}

func NewBlacklistHandlers(db *sql.DB, cfg *config.Config) *BlacklistHandlers {
	return &BlacklistHandlers{db: db, cfg: cfg}
}

func (h *BlacklistHandlers) Register(r chi.Router, authMW func(http.Handler) http.Handler) {
	// IP blacklist
	r.With(authMW).Get("/api/ip-blacklist", listHandler(h.db, "ip_blacklist", "ip"))
	r.With(authMW).Post("/api/ip-blacklist", h.AddIP)
	r.With(authMW).Delete("/api/ip-blacklist/clear-all", clearAllHandler(h.db, "ip_blacklist", h.cfg, "ip"))
	r.With(authMW).Post("/api/ip-blacklist/bulk-delete", bulkDeleteHandler(h.db, "ip_blacklist", h.cfg))
	r.With(authMW).Delete("/api/ip-blacklist/{id}", deleteByIDHandler(h.db, "ip_blacklist", h.cfg))

	// IP whitelist
	r.With(authMW).Get("/api/ip-whitelist", listHandler(h.db, "ip_whitelist", "ip"))
	r.With(authMW).Post("/api/ip-whitelist", h.AddIPWhitelist)
	r.With(authMW).Post("/api/ip-whitelist/import", h.ImportAllowed("ip_whitelist", "ip", allowedIPValue))
	// The allowed lists are exported too (ip_whitelist.txt for Squid, and the
	// names the domain export leaves out), so a change requests an export like
	// every other list change. They used to pass no config here and the add
	// handlers requested nothing: an allowed entry took effect only at the
	// next blacklist change.
	r.With(authMW).Delete("/api/ip-whitelist/clear-all", clearAllHandler(h.db, "ip_whitelist", h.cfg, "ip"))
	r.With(authMW).Post("/api/ip-whitelist/bulk-delete", bulkDeleteHandler(h.db, "ip_whitelist", h.cfg))
	r.With(authMW).Delete("/api/ip-whitelist/{id}", deleteByIDHandler(h.db, "ip_whitelist", h.cfg))

	// Domain blacklist
	r.With(authMW).Get("/api/domain-blacklist", listHandler(h.db, "domain_blacklist", "domain"))
	r.With(authMW).Post("/api/domain-blacklist", h.AddDomain)
	r.With(authMW).Delete("/api/domain-blacklist/clear-all", clearAllHandler(h.db, "domain_blacklist", h.cfg, "domain"))
	r.With(authMW).Post("/api/domain-blacklist/bulk-delete", bulkDeleteHandler(h.db, "domain_blacklist", h.cfg))
	r.With(authMW).Delete("/api/domain-blacklist/{id}", deleteByIDHandler(h.db, "domain_blacklist", h.cfg))

	// Domain whitelist
	r.With(authMW).Get("/api/domain-whitelist", listHandler(h.db, "domain_whitelist", "domain"))
	r.With(authMW).Post("/api/domain-whitelist", h.AddDomainWhitelist)
	r.With(authMW).Post("/api/domain-whitelist/import", h.ImportAllowed("domain_whitelist", "domain", allowedDomainValue))
	r.With(authMW).Delete("/api/domain-whitelist/clear-all", clearAllHandler(h.db, "domain_whitelist", h.cfg, "domain"))
	r.With(authMW).Post("/api/domain-whitelist/bulk-delete", bulkDeleteHandler(h.db, "domain_whitelist", h.cfg))
	r.With(authMW).Delete("/api/domain-whitelist/{id}", deleteByIDHandler(h.db, "domain_whitelist", h.cfg))

	// Egress destination allowlist (default-deny egress). Single table, entries
	// classified as 'cidr' or 'domain'; pass h.cfg so deletes re-export.
	r.With(authMW).Get("/api/egress-allowlist", listHandler(h.db, "dst_allowlist", "entry"))
	r.With(authMW, snapshotBefore("a default-deny allowlist addition")).Post("/api/egress-allowlist", h.AddDstAllow)
	r.With(authMW, snapshotBefore("emptying the default-deny allowlist")).Delete("/api/egress-allowlist/clear-all", clearAllHandler(h.db, "dst_allowlist", h.cfg, "entry"))
	r.With(authMW, snapshotBefore("a default-deny allowlist removal")).Post("/api/egress-allowlist/bulk-delete", bulkDeleteHandler(h.db, "dst_allowlist", h.cfg))
	r.With(authMW, snapshotBefore("a default-deny allowlist removal")).Delete("/api/egress-allowlist/{id}", deleteByIDHandler(h.db, "dst_allowlist", h.cfg))

	// Import endpoints
	r.With(authMW).Post("/api/blacklists/import", h.Import)
	r.With(authMW).Post("/api/blacklists/import-geo", h.ImportGeo)
	r.With(authMW).Post("/api/ip-blacklist/import", h.ImportIPLegacy)
	r.With(authMW).Post("/api/domain-blacklist/import", h.ImportDomainLegacy)

	h.registerListSources(r, authMW)
	h.registerClientGroups(r, authMW)
	h.registerPresets(r, authMW)
}

// ── generic list handler ──────────────────────────────────────────────────────

func listHandler(db *sql.DB, table, col database.SQLText) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		limit := clamp(queryInt(r, "limit", 100), 1, 1000)
		offset := max0(queryInt(r, "offset", 0))
		search := r.URL.Query().Get("search")

		var total int
		var rows *sql.Rows
		var err error

		// A list whose entries record their source is listed with it:
		// source_kind, source and source_label are null for an entry whose
		// source was not recorded.
		selectFrom := "SELECT e.* FROM " + table + " e" // slopless-disable-line VBC-004 -- SQL text is SQLText from constants and placeholders, values are bound (database/sqltext.go)
		if database.IsSourceList(string(table)) {
			selectFrom = "SELECT e.*, s.kind AS source_kind, s.source AS source, s.label AS source_label FROM " + table + " e LEFT JOIN list_sources s ON s.id = e.source_id" // slopless-disable-line VBC-004 -- SQL text is SQLText from constants and placeholders, values are bound (database/sqltext.go)
		}
		if search != "" {
			// Escape LIKE metacharacters
			escaped := strings.NewReplacer("%", "\\%", "_", "\\_").Replace(search)
			like := "%" + escaped + "%"
			total, err = countRows(db, "SELECT COUNT(*) FROM "+table+" WHERE "+col+` LIKE ? ESCAPE '\' OR description LIKE ? ESCAPE '\'`, like, like) // slopless-disable-line VBC-004 -- SQL text is SQLText from constants and placeholders, values are bound (database/sqltext.go)
			if err == nil {
				rows, err = db.Query(string(selectFrom+" WHERE e."+col+` LIKE ? ESCAPE '\' OR e.description LIKE ? ESCAPE '\' ORDER BY e.id DESC LIMIT ? OFFSET ?`), like, like, limit, offset) // slopless-disable-line VBC-004 -- SQL text is SQLText from constants and placeholders, values are bound (database/sqltext.go)
			}
		} else {
			total, err = countRows(db, "SELECT COUNT(*) FROM "+table) // slopless-disable-line VBC-004 -- SQL text is SQLText from constants and placeholders, values are bound (database/sqltext.go)
			if err == nil {
				rows, err = db.Query(string(selectFrom+" ORDER BY e.id DESC LIMIT ? OFFSET ?"), limit, offset)
			}
		}
		if err != nil {
			writeInternalError(w, "list_blacklist", err)
			return
		}
		defer rows.Close()
		cols, _ := rows.Columns()
		var result []map[string]any
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			rows.Scan(ptrs...) //nolint:errcheck
			row := map[string]any{}
			for i, c := range cols {
				row[c] = vals[i]
			}
			result = append(result, row)
		}
		if result == nil {
			result = []map[string]any{}
		}
		writeList(w, result, ListMeta{Total: total, Limit: limit, Offset: offset})
	}
}

func deleteByIDHandler(db *sql.DB, table string, cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		// The entry is read first so the audit row names it: "id=42" says
		// nothing once the row is gone.
		var entry string
		_ = db.QueryRow(fmt.Sprintf("SELECT %s FROM %s WHERE id=?", listColumns[table], table), id).Scan(&entry)
		res, err := db.Exec(fmt.Sprintf("DELETE FROM %s WHERE id=?", table), id)
		if err != nil {
			writeInternalError(w, "delete_blacklist_entry", err)
			return
		}
		if n, _ := res.RowsAffected(); n == 0 {
			writeError(w, http.StatusNotFound, "entry not found")
			return
		}
		if cfg != nil {
			requestExport()
		}
		auditChange(db, r, "remove_"+auditListName(table), entry, nil)
		writeJSON(w, http.StatusOK, map[string]string{"status": "success", "message": "entry removed"})
	}
}

func bulkDeleteHandler(db *sql.DB, table string, cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req models.BulkDeleteRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "ids required")
			return
		}
		// `required,min=1` — the empty-list check this replaces.
		if err := validate.Struct(&req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		placeholders := strings.Repeat("?,", len(req.IDs))
		placeholders = placeholders[:len(placeholders)-1]
		args := make([]any, len(req.IDs))
		for i, id := range req.IDs {
			args[i] = id
		}
		dry, ok := dryRun(w, r)
		if !ok {
			return
		}
		if dry {
			var n int64
			if err := db.QueryRow(fmt.Sprintf("SELECT COUNT(*) FROM %s WHERE id IN (%s)", table, placeholders), args...).Scan(&n); err != nil {
				writeInternalError(w, "bulk_delete_preview", err)
				return
			}
			writeDryRun(w, map[string]any{"removed": n})
			return
		}
		res, err := db.Exec(fmt.Sprintf("DELETE FROM %s WHERE id IN (%s)", table, placeholders), args...)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "database error")
			return
		}
		deleted, _ := res.RowsAffected()
		if deleted > 0 && cfg != nil {
			requestExport()
		}
		if deleted > 0 {
			auditChange(db, r, "bulk_remove_"+auditListName(table), "", map[string]any{"removed": deleted})
		}
		// removed is the word the other list removals answer with; deleted
		// stays for the callers that read it.
		writeJSON(w, http.StatusOK, map[string]any{"status": "success", "data": map[string]any{"removed": deleted, "deleted": deleted}})
	}
}

func clearAllHandler(db *sql.DB, table string, cfg *config.Config, col string) http.HandlerFunc {
	_ = col
	return func(w http.ResponseWriter, r *http.Request) {
		dry, ok := dryRun(w, r)
		if !ok {
			return
		}
		if dry {
			var n int64
			if err := db.QueryRow(fmt.Sprintf("SELECT COUNT(*) FROM %s", table)).Scan(&n); err != nil {
				writeInternalError(w, "clear_all_preview", err)
				return
			}
			writeDryRun(w, map[string]any{"removed": n})
			return
		}
		res, err := db.Exec(fmt.Sprintf("DELETE FROM %s", table))
		if err != nil {
			writeInternalError(w, "clear_all_blacklist", err)
			return
		}
		// The count is what the DELETE removed, not a COUNT read before it.
		removed, _ := res.RowsAffected()
		count := int(removed)
		if cfg != nil {
			requestExport()
		}
		auditChange(db, r, "clear_"+auditListName(table), "", map[string]any{"removed": removed})
		writeJSON(w, http.StatusOK, map[string]any{"status": "success", "message": fmt.Sprintf("Cleared %d entries", count), "data": map[string]any{"removed": removed}})
	}
}

// ── IP blacklist ──────────────────────────────────────────────────────────────

func (h *BlacklistHandlers) AddIP(w http.ResponseWriter, r *http.Request) {
	var item models.IPListItem
	if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := validate.Struct(&item); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ip := strings.TrimSpace(item.IP)
	if !isValidCIDR(ip) {
		writeError(w, http.StatusBadRequest, notAnIPMessage(ip))
		return
	}
	if isLANBogonCIDR(ip) {
		writeError(w, http.StatusBadRequest, "private, LAN and reserved ranges cannot be blocked: the IP blacklist is matched against destinations and denied before LAN destinations are allowed, so every client would lose the services on your network")
		return
	}
	sourceID, err := manualSource(h.db, "ip_blacklist")
	if err != nil {
		writeInternalError(w, "add_ip_blacklist", err)
		return
	}
	_, err = h.db.Exec("INSERT INTO ip_blacklist(ip, description, source_id) VALUES(?,?,?)", ip, item.Description, sourceID)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			h.addListedByHand(w, r, "ip_blacklist", ip, sourceID)
			return
		}
		writeInternalError(w, "add_ip_blacklist", err)
		return
	}
	requestExport()
	database.Audit(h.db, requestUser(r), "add_ip_blacklist", ip, item.Description)
	writeJSON(w, http.StatusOK, map[string]string{"status": "success", "message": "IP added to blacklist"})
}

func (h *BlacklistHandlers) AddIPWhitelist(w http.ResponseWriter, r *http.Request) {
	var item models.IPListItem
	if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := validate.Struct(&item); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ip, refusal := allowedIPValue(item.IP)
	if refusal != "" {
		writeError(w, http.StatusBadRequest, refusal)
		return
	}
	sourceID, err := manualSource(h.db, "ip_whitelist")
	if err != nil {
		writeInternalError(w, "add_ip_whitelist", err)
		return
	}
	_, err = h.db.Exec("INSERT INTO ip_whitelist(ip, description, source_id) VALUES(?,?,?)", ip, item.Description, sourceID)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			h.addListedByHand(w, r, "ip_whitelist", ip, sourceID)
			return
		}
		writeInternalError(w, "add_ip_whitelist", err)
		return
	}
	requestExport()
	database.Audit(h.db, requestUser(r), "add_ip_whitelist", ip, item.Description)
	writeJSON(w, http.StatusOK, map[string]string{"status": "success", "message": "IP added to whitelist"})
}

// ── Domain blacklist ──────────────────────────────────────────────────────────

func (h *BlacklistHandlers) AddDomain(w http.ResponseWriter, r *http.Request) {
	var item models.DomainListItem
	if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := validate.Struct(&item); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	domain := strings.TrimSpace(strings.ToLower(item.Domain))
	// Strip URL scheme if present.
	if strings.HasPrefix(domain, "http://") || strings.HasPrefix(domain, "https://") {
		u, err := url.Parse(domain)
		if err != nil || u.Hostname() == "" {
			writeError(w, http.StatusBadRequest, "invalid domain URL")
			return
		}
		domain = u.Hostname()
	}
	// The value is written, one per line, into the Squid ACL file and the
	// dnsmasq hosts file. Checking only for a space let a tab or a newline
	// through, and a second line in a hosts file is a second DNS record
	// (audit: domain-newline-into-hosts-file). Validate the syntax, not the absence of one character.
	if !isValidDomainEntry(domain) {
		writeError(w, http.StatusBadRequest, notADomainMessage(domain))
		return
	}
	if limit := database.DomainBlacklistLimit(); h.domainCount() >= limit {
		writeError(w, http.StatusRequestEntityTooLarge, domainLimitMessage(limit))
		return
	}
	sourceID, err := manualSource(h.db, "domain_blacklist")
	if err != nil {
		writeInternalError(w, "add_domain_blacklist", err)
		return
	}
	_, err = h.db.Exec("INSERT INTO domain_blacklist(domain, description, source_id) VALUES(?,?,?)", domain, item.Description, sourceID)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			h.addListedByHand(w, r, "domain_blacklist", domain, sourceID)
			return
		}
		writeInternalError(w, "add_domain_blacklist", err)
		return
	}
	requestExport()
	database.Audit(h.db, requestUser(r), "add_domain_blacklist", domain, item.Description)
	writeJSON(w, http.StatusOK, map[string]string{"status": "success", "message": "Domain added to blacklist"})
}

// wildcardEgressMessage refuses "*.example.com" on the egress allowlist. The
// domain entries reach Squid verbatim as a dstdomain ACL, which reads "*." as
// part of a literal host name that matches nothing (the watchdog strips it from
// the blacklist for the same reason): the entry would be listed as allowed and
// allow nothing. A leading dot is the dstdomain form for a domain and every
// name under it, which include_subdomains writes.
const wildcardEgressMessage = "send example.com with include_subdomains (or write .example.com, with a leading dot) to allow example.com and every name under it: *.example.com would match nothing"

// AddDstAllow adds an entry to the egress destination allowlist (default-deny
// egress). The entry is auto-classified: an IP or CIDR is stored as 'cidr'
// (Squid `dst`), anything else as a domain (Squid `dstdomain`).
// egressEntryType classifies an egress allowlist entry into the two values the
// exporter understands. It is the single definition of that rule: the value
// decides which enforcement file the entry reaches, and having a second writer
// (the config restore) guess differently is what let a restored CIDR land in
// the domain ACL (SECURE-DOM-01).
func egressEntryType(entry string) string {
	if isValidCIDR(entry) || net.ParseIP(entry) != nil {
		return "cidr"
	}
	return "domain"
}

func (h *BlacklistHandlers) AddDstAllow(w http.ResponseWriter, r *http.Request) {
	var item models.EgressAllowItem
	if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := validate.Struct(&item); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	entry := strings.TrimSpace(strings.ToLower(item.Entry))
	if entry == "" || strings.ContainsAny(entry, " ") {
		writeError(w, http.StatusBadRequest, "invalid entry")
		return
	}
	typ := egressEntryType(entry)
	if typ != "cidr" && (!strings.Contains(entry, ".") || !isValidDomainEntry(entry)) {
		writeError(w, http.StatusBadRequest, "entry must be an IP, CIDR, or domain")
		return
	}
	if typ == "domain" && strings.HasPrefix(entry, "*.") {
		writeError(w, http.StatusBadRequest, wildcardEgressMessage)
		return
	}
	// include_subdomains is the explicit form of the leading dot: the stored
	// entry, the export and Squid are the same either way. It has no meaning
	// for an address.
	if item.IncludeSubdomains {
		if typ != "domain" {
			writeError(w, http.StatusBadRequest, "include_subdomains applies to a domain, not to an IP address or network")
			return
		}
		entry = "." + strings.TrimPrefix(entry, ".")
	}
	_, err := h.db.Exec("INSERT INTO dst_allowlist(entry, type, description) VALUES(?,?,?)", entry, typ, item.Description)
	if err != nil {
		// An entry already on the allowlist stays as it is, and the answer
		// says so the way the other lists do. It was a 400 with the same
		// code as a malformed entry, so a script that re-applies its
		// allowlist could tell "already there" from "refused" only by
		// matching the detail text.
		if strings.Contains(err.Error(), "UNIQUE") {
			writeJSON(w, http.StatusOK, map[string]any{
				"status":  "success",
				"message": fmt.Sprintf("%q is already on the egress allowlist", entry),
				"data":    map[string]any{"already_listed": true},
			})
			return
		}
		writeInternalError(w, "add_egress_allowlist", err)
		return
	}
	requestExport()
	database.Audit(h.db, requestUser(r), "add_egress_allowlist", entry, item.Description)
	writeJSON(w, http.StatusOK, map[string]string{"status": "success", "message": "Entry added to egress allowlist"})
}

func (h *BlacklistHandlers) AddDomainWhitelist(w http.ResponseWriter, r *http.Request) {
	var item models.DomainListItem
	if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := validate.Struct(&item); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	domain, refusal := allowedDomainValue(item.Domain)
	if refusal != "" {
		writeError(w, http.StatusBadRequest, refusal)
		return
	}
	entryType := "fqdn"
	sourceID, err := manualSource(h.db, "domain_whitelist")
	if err != nil {
		writeInternalError(w, "add_domain_whitelist", err)
		return
	}
	_, err = h.db.Exec("INSERT INTO domain_whitelist(domain, type, description, source_id) VALUES(?,?,?,?)", domain, entryType, item.Description, sourceID)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			h.addListedByHand(w, r, "domain_whitelist", domain, sourceID)
			return
		}
		writeInternalError(w, "add_domain_whitelist", err)
		return
	}
	requestExport()
	database.Audit(h.db, requestUser(r), "add_domain_whitelist", domain, item.Description)
	writeJSON(w, http.StatusOK, map[string]string{"status": "success", "message": fmt.Sprintf("Domain added to whitelist (type: %s)", entryType)})
}

// ── Import ─────────────────────────────────────────────────────────────────────

// maxImportSize bounds a blacklist download. It is deliberately far below the
// container's memory limit (128M in both compose files): downloadWithRetry
// buffers the whole response and the parse then builds a dedupe set over it, so
// a cap above the budget means the process is OOM-killed before the cap can
// fire — the guard would read as protection and provide none (SECURE-INPT-01).
// It is the auto-refresh's cap too (workers.MaxFeedBytes), so the two cannot
// drift.
const maxImportSize = workers.MaxFeedBytes

// Import ingests a blacklist feed, from a URL or an inline body, into the IP or
// domain blacklist. It was a single 155-line body at CCN 41 — the repository's
// most complex unit (SECURE-QUAL-02) — mixing four separable jobs: deciding
// where the bytes come from, classifying each line, de-duplicating against what
// is already stored, and writing the result in batches. Each is now its own
// function, and this one is the sequence of them.
func (h *BlacklistHandlers) Import(w http.ResponseWriter, r *http.Request) {
	var req models.ImportBlacklistRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := validate.Struct(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	blType := strings.ToLower(req.Type)
	table, col, ok := importTarget(blType)
	if !ok {
		writeError(w, http.StatusBadRequest, "type must be 'ip' or 'domain'")
		return
	}

	content, status, detail := resolveImportSource(&req)
	if status != 0 {
		writeError(w, status, detail)
		return
	}

	var stored int
	if err := h.db.QueryRow(fmt.Sprintf("SELECT COUNT(*) FROM %s", table)).Scan(&stored); err != nil {
		log.Error().Err(err).Str("table", table).Msg("import: cannot count existing entries")
		writeError(w, http.StatusInternalServerError, "database error reading existing entries")
		return
	}

	candidates, stats := parseImportFeed(content, blType)
	toInsert, listed, err := h.partitionImportCandidates(table, col, candidates, &stats)
	if err != nil {
		log.Error().Err(err).Str("table", table).Msg("import: cannot check existing entries")
		writeError(w, http.StatusInternalServerError, "database error reading existing entries")
		return
	}
	// All or nothing: a partial import would leave an arbitrary slice of the
	// list, and the limit is what keeps dnsmasq inside its memory.
	if limit := database.DomainBlacklistLimit(); table == "domain_blacklist" && stored+len(toInsert) > limit {
		writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf(
			"import refused: the domain blacklist would hold %d entries; %s", stored+len(toInsert), domainLimitMessage(limit)))
		return
	}
	var sourceID int64
	if len(toInsert) > 0 || len(listed) > 0 {
		sourceID, err = importSource(h.db, table, &req)
		if err != nil {
			writeInternalError(w, "import_source", err)
			return
		}
	}
	insertFailed := h.insertImported(table, col, sourceID, toInsert)
	stats.added -= insertFailed
	stats.skipped += insertFailed
	// Lines already on the list stay there, and this source lists them too: if
	// the source that added them first is removed, they are not lost.
	if stats.alsoListed, err = database.LinkAllListed(h.db, table, sourceID, listed); err != nil {
		log.Error().Err(err).Str("table", table).Msg("import: the entries already listed were not recorded under this source")
	}

	if stats.added > 0 {
		requestExport()
	} else if sourceID != 0 && stats.alsoListed == 0 {
		database.DropSourceIfEmpty(h.db, table, sourceID)
	}
	auditImport(h.db, r, table, &req, stats)
	msg := fmt.Sprintf("Successfully imported %d entries (%d skipped/invalid)", stats.added, stats.skipped)
	if stats.bogonSkipped > 0 {
		msg += fmt.Sprintf("; %d private, LAN or reserved ranges were dropped (blocking them would cut every client off from the services on your network)", stats.bogonSkipped)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "success",
		"message": msg,
		"data":    map[string]any{"added": stats.added, "skipped": stats.skipped, "bogon_skipped": stats.bogonSkipped, "also_listed": stats.alsoListed},
	})
}

// auditImport records an import that ran: the URL it read (or none for pasted
// text), the Popular list's name when the request names one, and the counts
// the response reports. It is written whether or not anything was new, so an
// import that added nothing is visible too.
func auditImport(db *sql.DB, r *http.Request, table string, req *models.ImportBlacklistRequest, stats importStats) {
	details := map[string]any{"added": stats.added, "skipped": stats.skipped}
	if stats.bogonSkipped > 0 {
		details["bogon_skipped"] = stats.bogonSkipped
	}
	target := ""
	if req.URL != "" {
		details["from"] = "url"
		target = redactURL(req.URL)
		if name := strings.TrimSpace(req.Name); name != "" {
			details["name"] = name
		}
	} else {
		details["from"] = "paste"
	}
	auditChange(db, r, "import_"+auditListName(table), target, details)
}

// importSource is the source an import's entries are recorded under: the URL
// (one source per URL, named after the Popular list when the request names
// one), or a new pasted-list source for inline content.
func importSource(db *sql.DB, table string, req *models.ImportBlacklistRequest) (int64, error) {
	if req.URL != "" {
		return database.KeyedSource(db, table, database.SourceURL, req.URL, strings.TrimSpace(req.Name))
	}
	return database.NewSource(db, table, database.SourcePaste, "")
}

// addListedByHand answers a value added by hand that is already on table: it
// stays as it is, and the list's manual source is recorded as another of its
// sources, so removing the list that added it first no longer takes it off.
// It used to answer 400 "already on", record nothing, and the value went with
// that list.
func (h *BlacklistHandlers) addListedByHand(w http.ResponseWriter, r *http.Request, table, value string, sourceID int64) {
	linked, err := database.LinkListed(h.db, table, value, sourceID)
	if err != nil {
		writeInternalError(w, "add_"+table, err)
		return
	}
	msg := fmt.Sprintf("%q is already on %s, added by hand", value, listLabels[table])
	if linked {
		msg = fmt.Sprintf("%q is already on %s; it is now also recorded as added by hand, so it stays if the list it came from is removed", value, listLabels[table])
		database.Audit(h.db, requestUser(r), "add_"+table, value, "already listed; recorded as added by hand")
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "success",
		"message": msg,
		"data":    map[string]any{"already_listed": true, "recorded_by_hand": linked},
	})
}

// manualSource is the one source a list's hand-added entries share.
func manualSource(db *sql.DB, table string) (int64, error) {
	return database.KeyedSource(db, table, database.SourceManual, "", "")
}

// domainCount is the number of domains in the blacklist (0 if unreadable; the
// insert that follows reports a database that cannot be read).
func (h *BlacklistHandlers) domainCount() int {
	var n int
	_ = h.db.QueryRow("SELECT COUNT(*) FROM domain_blacklist").Scan(&n)
	return n
}

func domainLimitMessage(limit int) string {
	return fmt.Sprintf("the domain blacklist is limited to %d entries (SPM_DNS_BLOCKLIST_MAX_DOMAINS): "+
		"dnsmasq holds every entry in memory, about 230 MiB per million; raise the limit together with the dns container's memory", limit)
}

// importTarget maps the request's list type to the table and column it feeds.
// An unknown type reports ok=false rather than defaulting to a table, so a typo
// cannot silently populate the IP blacklist with domains.
func importTarget(blType string) (table, col string, ok bool) {
	switch blType {
	case "ip":
		return "ip_blacklist", "ip", true
	case "domain":
		return "domain_blacklist", "domain", true
	default:
		return "", "", false
	}
}

// resolveImportSource returns the feed body to parse, or the HTTP status and
// detail the caller must send. A URL is fetched only after the SSRF check, and
// the download is bounded by maxImportSize.
func resolveImportSource(req *models.ImportBlacklistRequest) (content string, status int, detail string) {
	if req.URL != "" {
		return fetchImportURL(req.URL)
	}
	if req.Content != "" {
		return req.Content, 0, ""
	}
	return "", http.StatusBadRequest, "either 'url' or 'content' must be provided"
}

// fetchImportURL is the URL half of resolveImportSource. It is a variable so
// a test can serve a list without a public address; nothing else replaces it.
var fetchImportURL = func(rawURL string) (content string, status int, detail string) {
	if ssrf, err := isSSRFTarget(rawURL); err != nil || ssrf {
		if err != nil {
			return "", http.StatusBadRequest, "URL validation failed: " + err.Error()
		}
		return "", http.StatusForbidden, "requests to private/reserved networks are blocked"
	}
	return downloadImport(rawURL)
}

// downloadImport fetches a list the SSRF check has let through. A list above
// maxImportSize is a 413, at the first attempt: retried, it was downloaded
// three times and its 400 came after the server's 60 s WriteTimeout on a
// slow link, so the client got no answer at all.
func downloadImport(rawURL string) (content string, status int, detail string) {
	body, err := downloadWithRetry(rawURL, maxImportSize)
	var tooLarge *downloadTooLargeError
	if errors.As(err, &tooLarge) {
		if tooLarge.size > 0 {
			return "", http.StatusRequestEntityTooLarge, fmt.Sprintf(
				"the list at the URL is %d bytes, above the %d MB import cap", tooLarge.size, maxImportSize>>20)
		}
		return "", http.StatusRequestEntityTooLarge, fmt.Sprintf(
			"the list at the URL is larger than the %d MB import cap", maxImportSize>>20)
	}
	if err != nil {
		return "", http.StatusBadRequest, "failed to fetch URL: " + err.Error()
	}
	return string(body), 0, ""
}

// importLookupBatch bounds the IN (...) lookup against SQLite's UNIQUE index
// so deduplication never loads the entire blacklist table into Go memory.
const importLookupBatch = 500

// partitionImportCandidates splits deduplicated feed candidates into entries
// not yet stored (toInsert) and entries already in table (listed), querying
// SQLite in bounded chunks against the UNIQUE column index.
func (h *BlacklistHandlers) partitionImportCandidates(table, col string, candidates []string, stats *importStats) (toInsert, listed []string, err error) {
	for i := 0; i < len(candidates); i += importLookupBatch {
		end := i + importLookupBatch
		if end > len(candidates) {
			end = len(candidates)
		}
		chunk := candidates[i:end]
		placeholders := strings.Repeat("?,", len(chunk))
		placeholders = placeholders[:len(placeholders)-1]
		args := make([]any, len(chunk))
		for j, c := range chunk {
			args[j] = c
		}
		rows, qerr := h.db.Query(fmt.Sprintf("SELECT %s FROM %s WHERE %s IN (%s)", col, table, col, placeholders), args...) // #nosec G201 -- table and col come from importTarget constants
		if qerr != nil {
			return nil, nil, qerr
		}
		inDB := make(map[string]struct{}, len(chunk))
		for rows.Next() {
			var v string
			if scanErr := rows.Scan(&v); scanErr != nil {
				log.Warn().Err(scanErr).Str("table", table).Msg("import: skipping malformed existing row in dedup lookup")
				continue
			}
			inDB[v] = struct{}{}
		}
		if rerr := rows.Err(); rerr != nil {
			log.Warn().Err(rerr).Str("table", table).Msg("import: dedup lookup cursor terminated with error; duplicate count may be off")
		}
		_ = rows.Close()
		for _, c := range chunk {
			if _, exists := inDB[c]; exists {
				stats.skipped++
				listed = append(listed, c)
			} else {
				stats.added++
				toInsert = append(toInsert, c)
			}
		}
	}
	return toInsert, listed, nil
}

// entryVerdict is what the parser decided about one feed line. The distinction
// between ignored and invalid is what keeps the response counters honest: a
// comment is not a rejected entry, and must not inflate "skipped".
// entryVerdict is what a feed line comes to (listentry, shared with the
// refresh worker so a line means the same entry on both paths).
type entryVerdict = listentry.Verdict

const (
	entryIgnored  = listentry.Ignored  // blank line or comment, not counted at all
	entryAccepted = listentry.Accepted // importable
	entryInvalid  = listentry.Invalid  // counted as skipped
	entryBogon    = listentry.Bogon    // counted as skipped and as bogon_skipped
)

// importStats are the counters returned to the caller.
type importStats struct {
	added        int
	skipped      int
	bogonSkipped int
	// alsoListed: lines already on the list, now recorded under this import's
	// source too (database.LinkAllListed). Counted in skipped as well.
	alsoListed int
}

// parseImportFeed classifies every line of the feed and deduplicates within
// the feed itself without loading existing database rows into memory.
func parseImportFeed(content, blType string) (candidates []string, stats importStats) {
	seen := map[string]struct{}{}
	for _, line := range strings.Split(content, "\n") {
		entry, verdict := classifyImportEntry(line, blType)
		switch verdict {
		case entryIgnored:
			continue
		case entryBogon:
			stats.bogonSkipped++
			stats.skipped++
			continue
		case entryInvalid:
			stats.skipped++
			continue
		case entryAccepted:
		}
		if _, dup := seen[entry]; dup {
			stats.skipped++
			continue
		}
		seen[entry] = struct{}{}
		candidates = append(candidates, entry)
	}
	return candidates, stats
}

// classifyImportEntry extracts the entry from one feed line and judges it
// (listentry.Parse).
func classifyImportEntry(line, blType string) (string, entryVerdict) {
	return listentry.Parse(line, listentry.Kind(blType))
}

// importBatchSize bounds one transaction. A feed of hundreds of thousands of
// entries is committed in chunks so a single failure costs one batch, not the
// whole import.
const importBatchSize = 5000

// insertImported writes the parsed rows and returns how many did not land, so
// the response counters describe the database rather than the parse.
func (h *BlacklistHandlers) insertImported(table, col string, sourceID int64, toInsert []string) int {
	insertFailed := 0
	for i := 0; i < len(toInsert); i += importBatchSize {
		end := i + importBatchSize
		if end > len(toInsert) {
			end = len(toInsert)
		}
		tx, err := h.db.Begin()
		if err != nil {
			log.Error().Err(err).Msg("batch insert begin failed")
			insertFailed += end - i
			continue
		}
		stmt, err := tx.Prepare(fmt.Sprintf("INSERT OR IGNORE INTO %s (%s, description, source_id) VALUES(?,'',?)", table, col))
		if err != nil {
			_ = tx.Rollback()
			log.Error().Err(err).Msg("batch insert prepare failed")
			insertFailed += end - i
			continue
		}
		for _, entry := range toInsert[i:end] {
			if _, err := stmt.Exec(entry, sourceID); err != nil {
				insertFailed++
				log.Debug().Err(err).Str("entry", entry).Msg("import: row insert failed")
			}
		}
		stmt.Close() //nolint:errcheck
		if err := tx.Commit(); err != nil {
			_ = tx.Rollback()
			log.Error().Err(err).Msg("batch insert commit failed")
			insertFailed += end - i
		}
	}
	return insertFailed
}

// maxGeoCountries mirrors the bound declared on ImportGeoBlacklistRequest.
const maxGeoCountries = 50

// geoFetchConcurrency bounds the parallel feed downloads, and geoFeedTimeout
// bounds each one. Together they keep a 50-country import inside the server's
// 60-second WriteTimeout instead of outliving it (SECURE-PERF-01).
const (
	geoFetchConcurrency = 8
	geoFeedTimeout      = 10 * time.Second
)

func (h *BlacklistHandlers) ImportGeo(w http.ResponseWriter, r *http.Request) {
	var req models.ImportGeoBlacklistRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "countries list required")
		return
	}
	// `required,min=1,max=50`. The upper bound is load-bearing, not hygiene:
	// without it an authenticated caller could post millions of entries and,
	// since duplicates were not collapsed, drive two 30s outbound fetches per
	// element from inside the request goroutine — an unbounded amplifier that
	// never returns (SECURE-DOM-01). It was enforced here by hand because the
	// tag that declared it was inert; now the tag is the enforcement
	// (SECURE-DOM-02), and maxGeoCountries below asserts the two agree.
	if err := validate.Struct(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Countries = normaliseCountryCodes(req.Countries)

	existing := h.existingBlacklistIPs()
	results := h.fetchGeoFeeds(req.Countries)

	totalImported, importedCountries := 0, 0
	var fetchErrors []string
	for _, res := range results {
		committed, counted, errMsg := h.importGeoCountry(res, existing)
		if errMsg != "" {
			fetchErrors = append(fetchErrors, errMsg)
			continue
		}
		totalImported += committed
		if counted {
			importedCountries++
		}
	}

	// A failure that imported nothing is a failure; a partial import must say
	// which countries failed rather than reporting an unqualified success.
	if totalImported == 0 && len(fetchErrors) > 0 {
		writeError(w, http.StatusBadGateway, strings.Join(fetchErrors, "; "))
		return
	}
	requestExport()
	geoDetails := map[string]any{"added": totalImported, "countries": importedCountries, "requested": len(req.Countries)}
	if len(fetchErrors) > 0 {
		geoDetails["failed"] = fetchErrors
	}
	auditChange(h.db, r, "geo_block", strings.ToUpper(strings.Join(req.Countries, ",")), geoDetails)
	resp := map[string]any{
		"status":  "success",
		"message": fmt.Sprintf("Imported %d IP blocks for %d of %d countries", totalImported, importedCountries, len(req.Countries)),
		"data":    map[string]any{"imported": totalImported, "countries_imported": importedCountries, "countries_requested": len(req.Countries)},
	}
	if len(fetchErrors) > 0 {
		resp["status"] = "partial"
		resp["data"].(map[string]any)["errors"] = fetchErrors
	}
	writeJSON(w, http.StatusOK, resp)
}

// normaliseCountryCodes lowercases, trims and de-duplicates the requested
// codes, dropping empty ones.
func normaliseCountryCodes(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, c := range in {
		cc := strings.ToLower(strings.TrimSpace(c))
		if cc == "" {
			continue
		}
		if _, dup := seen[cc]; dup {
			continue
		}
		seen[cc] = struct{}{}
		out = append(out, cc)
	}
	return out
}

// existingBlacklistIPs is the set of addresses already in ip_blacklist, so an
// import does not insert what is there.
func (h *BlacklistHandlers) existingBlacklistIPs() map[string]struct{} {
	existing := map[string]struct{}{}
	rows, _ := h.db.Query("SELECT ip FROM ip_blacklist")
	if rows == nil {
		return existing
	}
	for rows.Next() {
		var v string
		rows.Scan(&v) //nolint:errcheck
		existing[v] = struct{}{}
	}
	rows.Close()
	return existing
}

// geoFetched is one country's feed, or why it could not be had.
type geoFetched struct {
	cc      string
	content string
	err     string
}

// geoClient picks the HTTP client for the feeds.
//
// SECURE-INPT-03. The default feeds are third-party hosts we do not control,
// so a hijacked or compromised upstream must not be able to redirect us at
// an internal address: those go through the SSRF-safe client, which
// validates at dial time and on every redirect hop.
//
// An operator-supplied GEOIP_URL is a different case — pointing it at a
// mirror on the LAN is a legitimate self-hosting configuration, and the
// SSRF client would refuse exactly that. It gets a plain client with a
// bounded redirect chain instead: the operator chose the endpoint, so the
// address is their decision, but an unbounded redirect chain is not.
func (h *BlacklistHandlers) geoClient() *http.Client {
	if h.cfg.GeoIPURL == "" {
		return netguard.SSRFSafeClient()
	}
	return &http.Client{
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("stopped after 5 redirects")
			}
			return nil
		},
	}
}

// geoFeedURLs are the candidate URLs for one country's zone file.
func (h *BlacklistHandlers) geoFeedURLs(cc string) []string {
	if h.cfg.GeoIPURL != "" {
		return []string{h.cfg.GeoIPURL + "?cc=" + cc}
	}
	return []string{
		"https://www.ipdeny.com/ipblocks/data/countries/" + cc + ".zone",
		"https://raw.githubusercontent.com/herrbischoff/country-ip-blocks/master/ipv4/" + cc + ".cidr",
	}
}

// fetchGeoFeed tries each candidate URL until one answers 200.
func fetchGeoFeed(client *http.Client, cc string, urls []string) geoFetched {
	for _, u := range urls {
		resp, err := client.Get(u)
		if err != nil {
			continue
		}
		if resp.StatusCode == 200 {
			data, _ := readAll(resp.Body)
			resp.Body.Close() //nolint:errcheck
			return geoFetched{cc: cc, content: string(data)}
		}
		resp.Body.Close() //nolint:errcheck
	}
	return geoFetched{cc: cc, err: strings.ToUpper(cc) + ": no data"}
}

var geoCountryRE = regexp.MustCompile(`^[a-zA-Z]{2}$`)

// fetchGeoFeeds fetches the feeds CONCURRENTLY, bounded. Sequentially this was
// up to 50 countries times two candidate URLs at a 30-second timeout each,
// inside the request goroutine, against a server WriteTimeout of 60 seconds —
// so a large import reliably outlived its own response deadline while
// continuing to insert rows, and the operator was told it failed for work that
// was done. The bound is the same 8 the WAF uses for its notification pool, and
// the per-feed timeout drops to 10s: a country zone file that has not started
// arriving by then is not going to help (SECURE-PERF-01).
func (h *BlacklistHandlers) fetchGeoFeeds(countries []string) []geoFetched {
	client := h.geoClient()
	client.Timeout = geoFeedTimeout
	results := make([]geoFetched, len(countries))
	sem := make(chan struct{}, geoFetchConcurrency)
	var wg sync.WaitGroup
	for i, country := range countries {
		cc := strings.ToLower(country)
		if !geoCountryRE.MatchString(cc) {
			results[i] = geoFetched{cc: cc, err: cc + ": invalid country code"}
			continue
		}
		wg.Add(1)
		go func(i int, cc string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] = fetchGeoFeed(client, cc, h.geoFeedURLs(cc))
		}(i, cc)
	}
	wg.Wait()
	return results
}

// parseGeoZone is the rows a country's zone file adds: valid CIDR/IP lines that
// are not a private/bogon range (the ip_blacklist is a dst ACL denied before
// local_dst is allowed; the same guards as the regular import) and not already present. It records what it
// returns in existing. listed is the valid rows that were already present,
// which the country's source records too (database.LinkAllListed).
func parseGeoZone(content string, existing map[string]struct{}) (toInsert, listed []string) {
	fromZone := map[string]struct{}{}
	for _, line := range strings.Split(content, "\n") {
		ip := strings.TrimSpace(line)
		if ip == "" || strings.HasPrefix(ip, "#") {
			continue
		}
		if !isValidCIDR(ip) || isLANBogonCIDR(ip) {
			continue
		}
		if _, seen := fromZone[ip]; seen {
			continue
		}
		fromZone[ip] = struct{}{}
		if _, ex := existing[ip]; ex {
			listed = append(listed, ip)
			continue
		}
		toInsert = append(toInsert, ip)
		existing[ip] = struct{}{}
	}
	return toInsert, listed
}

// importGeoCountry inserts one country's feed. It returns the rows that
// COMMITTED, whether the country counts as imported (it had rows to insert and
// they went through, even if the database ignored them all as duplicates), and,
// when the country failed, the message for the response.
//
// Count rows that COMMITTED, not rows queued in memory. The previous code
// incremented before any database work and discarded the errors from Begin,
// Prepare, Exec and Commit, so a locked or read-only SQLite produced a 200
// reporting tens of thousands of imported blocks with nothing written
// (SECURE-ERR-01).
func (h *BlacklistHandlers) importGeoCountry(res geoFetched, existing map[string]struct{}) (committed int, counted bool, errMsg string) {
	if res.err != "" {
		return 0, false, res.err
	}
	if res.content == "" {
		return 0, false, strings.ToUpper(res.cc) + ": no data"
	}
	toInsert, listed := parseGeoZone(res.content, existing)
	if len(toInsert) == 0 && len(listed) == 0 {
		return 0, false, ""
	}
	// One source per country: a second import of the same country adds to it.
	sourceID, err := database.KeyedSource(h.db, "ip_blacklist", database.SourceGeo, strings.ToUpper(res.cc), "")
	if err == nil {
		committed, err = insertGeoBatch(h.db, sourceID, toInsert)
	}
	if err == nil {
		// Ranges already blocked stay, and the country lists them too.
		_, err = database.LinkAllListed(h.db, "ip_blacklist", sourceID, listed)
	}
	if err != nil {
		// Roll the in-memory dedupe set back so a retry can re-attempt these.
		for _, ip := range toInsert {
			delete(existing, ip)
		}
		return 0, false, strings.ToUpper(res.cc) + ": " + err.Error()
	}
	return committed, true, ""
}

// insertGeoBatch writes one country's blocks in a single transaction and
// returns how many rows were actually committed. Every error is checked: the
// caller reports a count, and a count that is not backed by a commit is a lie.
func insertGeoBatch(db *sql.DB, sourceID int64, rows []string) (int, error) {
	tx, err := db.Begin()
	if err != nil {
		return 0, fmt.Errorf("begin: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed

	stmt, err := tx.Prepare("INSERT INTO ip_blacklist(ip, description, source_id) VALUES(?,'',?)")
	if err != nil {
		return 0, fmt.Errorf("prepare: %w", err)
	}
	defer stmt.Close()

	inserted := 0
	for _, ip := range rows {
		res, err := stmt.Exec(ip, sourceID)
		if err != nil {
			// A UNIQUE collision is expected (the row is already blacklisted)
			// and is not a batch failure; anything else is.
			if strings.Contains(err.Error(), "UNIQUE") {
				continue
			}
			return 0, fmt.Errorf("insert %s: %w", ip, err)
		}
		if n, err := res.RowsAffected(); err == nil {
			inserted += int(n)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit: %w", err)
	}
	return inserted, nil
}

// ImportIPLegacy is a retired alias: it answers 410 Gone naming the
// replacement call. Kept registered so an old client gets a machine-readable
// status and a migration instruction rather than a 404.
func (h *BlacklistHandlers) ImportIPLegacy(w http.ResponseWriter, r *http.Request) {
	writeError(w, http.StatusGone, "Use POST /api/blacklists/import with type=ip instead")
}

func (h *BlacklistHandlers) ImportDomainLegacy(w http.ResponseWriter, r *http.Request) {
	writeError(w, http.StatusGone, "Use POST /api/blacklists/import with type=domain instead")
}

// ── propagate ─────────────────────────────────────────────────────────────────

// requestExport asks the owned exporter to publish the lists. It replaces the
// eight detached `go propagate(...)` spawns, which had no context, no owner, no
// concurrency bound and no way to report failure, and which ran the six-file
// export concurrently with itself (SECURE-CONC-03, SECURE-ERR-05).
func requestExport() { workers.RequestExport() }
