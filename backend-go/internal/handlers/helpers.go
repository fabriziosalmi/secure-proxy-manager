package handlers

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/database"
	appMW "github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/middleware"
	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/netguard"
	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/privacy"
)

// writeJSON serialises v as JSON and writes with the given status code.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v) //nolint:errcheck
}

// writeError sends a JSON error response. The shape is contractual —
// docs/api/reference.md states that errors are ALWAYS
// {"status": "error", "detail": "..."} — so detail must be a stable string
// this project controls, never a message from a dependency.
func writeError(w http.ResponseWriter, status int, detail string) {
	writeJSON(w, status, appMW.ErrorBody(status, detail))
}

// writeInternalError reports a server-side failure to the caller with a stable
// message, and puts the real cause in the log where it belongs.
//
// Fourteen handlers used to pass err.Error() straight into detail, so a
// contractual response string was whatever text the SQLite driver produced:
// unstable across a dependency bump this project's changelog would not mention,
// and useless to a UI that wanted to map it to something actionable
// (SECURE-API-04).
// countRows runs a COUNT query for a pagination envelope. The error is returned,
// not discarded: a failed count left total at 0 next to a page that the list
// query, run a moment later, might well have filled, so the response described a
// non-empty page as belonging to an empty collection and the caller could not
// tell.
func countRows(db *sql.DB, query database.SQLText, args ...any) (int, error) {
	var n int
	if err := db.QueryRow(string(query), args...).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

// dryRun reads ?dry_run= on a destructive operation: "true" asks what the
// operation would do, "false" or no value runs it. Any other value answers
// 400 and ok is false: dry_run=1 must not run the deletion its caller meant to
// preview.
func dryRun(w http.ResponseWriter, r *http.Request) (dry, ok bool) {
	switch v := r.URL.Query().Get("dry_run"); v {
	case "true":
		return true, true
	case "", "false":
		return false, true
	default:
		writeError(w, http.StatusBadRequest, "dry_run is true or false, not "+strconv.Quote(v))
		return false, false
	}
}

// writeDryRun answers a preview: data says what the operation would do, and
// dry_run says nothing was done.
func writeDryRun(w http.ResponseWriter, data map[string]any) {
	data["dry_run"] = true
	writeOK(w, data)
}

func writeInternalError(w http.ResponseWriter, op string, err error) {
	log.Error().Str("op", op).Err(err).Msg("request failed")
	writeJSON(w, http.StatusInternalServerError, map[string]string{
		"status": "error",
		"code":   "internal_error",
		"detail": "the server could not complete the request",
	})
}

// ListMeta is the pagination envelope shared by every collection endpoint.
type ListMeta struct {
	Total  int `json:"total"`
	Limit  int `json:"limit"`
	Offset int `json:"offset"`
	// Internal: on the client list, how many internal sources (the stack's
	// own traffic) it holds besides the Total clients. On the access log, how
	// many rows matching the filters were left out because their source is
	// internal; absent when none are left out (include_internal, source_ip).
	Internal *int `json:"internal,omitempty"`
	// RetentionDays: on the audit log, how many days a row is kept before
	// the retention worker prunes it (workers.AuditRetentionDays).
	RetentionDays *int `json:"retention_days,omitempty"`
}

// writeList is the single way a collection leaves this API.
//
// Collections used to come back in three incompatible shapes: the collection
// under data with the pagination as top-level siblings, the collection under
// data with no metadata at all, and the collection nested one level deeper
// under data.clients with its count beside it. No client-side helper could
// read a list without special-casing the endpoint, which is why the frontend
// carried `data?.data ?? data?.logs` (SECURE-API-02).
//
// The top-level total/limit/offset are still emitted alongside meta, marked
// deprecated: this API is published (docs/api/, an MCP server) so the old shape
// is kept reachable for a release rather than removed silently. Read meta.
func writeList(w http.ResponseWriter, items any, meta ListMeta) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "success",
		"data":   items,
		"meta":   meta,
		// Deprecated: read meta instead. Removed in the next contract version.
		"total":  meta.Total,
		"limit":  meta.Limit,
		"offset": meta.Offset,
	})
}

// writeOK sends a JSON success response.
func writeOK(w http.ResponseWriter, data any) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "success", "data": data})
}

// Network-safety primitives live in internal/netguard so the handlers and the
// background workers share one implementation. These thin wrappers keep the
// existing handler call sites unchanged.
func isValidCIDR(s string) bool           { return netguard.IsValidCIDR(s) }
func isBlockedIP(ip net.IP) bool          { return netguard.IsBlockedIP(ip) }
func isLANBogonCIDR(s string) bool        { return netguard.IsLANBogonCIDR(s) }
func isValidHostname(s string) bool       { return netguard.IsValidHostname(s) }
func isValidDomainEntry(s string) bool    { return netguard.IsValidDomainEntry(s) }
func isSSRFTarget(u string) (bool, error) { return netguard.IsSSRFTarget(u) }
func ssrfSafeClient() *http.Client        { return netguard.SSRFSafeClient() }

// internallyManagedSettings are written by the application itself (not the
// operator) and must never be set through the generic bulk-update or
// restore-config paths, where a crafted payload could otherwise rewrite trusted
// internal state (e.g. clearing the "admin password changed" flag).
var internallyManagedSettings = map[string]bool{
	"default_password_changed": true,
}

// isWritableSettingKey reports whether a settings key may be written through the
// bulk-update / restore-config endpoints: it must match the key-name convention,
// be within the length bound, and not be an internally-managed key or one of
// database.RetiredSettings (which nothing reads; their rows were deleted by
// schema versions 6 and 8, and two of them held tokens in clear).
func isWritableSettingKey(key string) bool {
	return len(key) <= 100 && validKeyRE.MatchString(key) && !internallyManagedSettings[key] && !database.IsRetiredSetting(key)
}

// downloadTooLargeError is a response above the caller's cap. It is not
// retried: the same URL is no smaller a second later, and each attempt reads
// up to the cap again.
type downloadTooLargeError struct {
	max  int64
	size int64 // the Content-Length the server announced, or 0 when it sent none
}

func (e *downloadTooLargeError) Error() string {
	if e.size > 0 {
		return fmt.Sprintf("response is %d bytes, above the %d byte cap", e.size, e.max)
	}
	return fmt.Sprintf("response exceeds %d bytes", e.max)
}

// downloadWithRetry fetches a URL (max maxBytes) with up to 3 attempts (exp
// backoff). A response above maxBytes fails at once.
func downloadWithRetry(rawURL string, maxBytes int64) ([]byte, error) {
	retryDelay := [3]time.Duration{0, 1 * time.Second, 2 * time.Second}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		time.Sleep(retryDelay[attempt])
		body, err := downloadOnce(rawURL, maxBytes)
		if err == nil {
			return body, nil
		}
		var tooLarge *downloadTooLargeError
		if errors.As(err, &tooLarge) {
			return nil, err
		}
		lastErr = err
	}
	return nil, fmt.Errorf("after 3 attempts: %w", lastErr)
}

// downloadClient is the client downloadOnce uses. It is a variable so a test
// can serve a list from a loopback server; nothing else replaces it.
var downloadClient = ssrfSafeClient

func downloadOnce(rawURL string, maxBytes int64) ([]byte, error) {
	// SSRF-safe client validates the destination IP at dial time and on every
	// redirect, so DNS rebinding between the pre-check and the fetch cannot reach
	// internal addresses.
	client := downloadClient()
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "SecureProxyManager/2.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	// An announced size above the cap is refused before the body is read.
	if resp.ContentLength > maxBytes {
		return nil, &downloadTooLargeError{max: maxBytes, size: resp.ContentLength}
	}
	lr := &limitedReader{r: resp.Body, n: maxBytes}
	data, err := readAll(lr)
	if lr.exceeded {
		return nil, &downloadTooLargeError{max: maxBytes}
	}
	return data, err
}

type limitedReader struct {
	r        interface{ Read([]byte) (int, error) }
	n        int64
	read     int64
	exceeded bool
}

func (lr *limitedReader) Read(p []byte) (int, error) {
	n, err := lr.r.Read(p)
	lr.read += int64(n)
	if lr.read > lr.n {
		lr.exceeded = true
		return 0, fmt.Errorf("size limit exceeded")
	}
	return n, err
}

func readAll(r interface{ Read([]byte) (int, error) }) ([]byte, error) {
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(ioReader{r}); err != nil && !errors.Is(err, io.EOF) {
		return buf.Bytes(), err
	}
	return buf.Bytes(), nil
}

// ioReader wraps a minimal Read interface into io.Reader for bytes.Buffer.ReadFrom.
type ioReader struct {
	r interface{ Read([]byte) (int, error) }
}

func (w ioReader) Read(p []byte) (int, error) { return w.r.Read(p) }

// extractDomain parses a destination like "http://example.com:443/path" → "example.com".
func extractDomain(dest string) string {
	d := dest
	for _, pfx := range []string{"https://", "http://", "ftp://"} {
		if strings.HasPrefix(d, pfx) {
			d = d[len(pfx):]
			break
		}
	}
	d = strings.SplitN(d, "/", 2)[0]
	d = strings.SplitN(d, ":", 2)[0]
	return strings.ToLower(d)
}

// maskIP masks an IPv4 address to /24 (192.168.1.7 to 192.168.1.x) and an IPv6
// address to /64 (2001:db8:1:2:3:4:5:6 to 2001:db8:1:2::x), returning "unknown"
// for anything that cannot be parsed as an address (package privacy).
func maskIP(ip string) string { return privacy.MaskIP(ip) }
