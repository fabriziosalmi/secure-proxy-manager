package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"strings"
	"testing"

	"secure-proxy-waf/internal/icap"

	"secure-proxy-waf/internal/engine"
)

func nopRC(s string) io.ReadCloser { return io.NopCloser(strings.NewReader(s)) }

// Comment-based and homoglyph evasions must be normalized so the existing
// signature rules still fire. We feed input through the same normalize → match
// path the handler uses.
func TestNormalizationDefeatsEvasion(t *testing.T) {
	cases := []struct {
		name  string
		raw   string
		block bool
	}{
		{"plain UNION SELECT", "a=1 UNION SELECT password FROM users", true},
		{"inline-comment SQLi", "a=1 UNION/**/SELECT password FROM users", true},
		{"multi-comment SQLi", "a=1 UN/**/ION/**/SELECT x", false}, // UN ION is not the UNION keyword — must NOT false-positive
		{"plain script tag", "<script>alert(1)</script>", true},
		{"html-comment split script", "<scr<!-- -->ipt>alert(1)", true},
		{"fullwidth script tag", "＜script＞alert(1)", true}, // ＜script＞ via NFKC
		{"benign query", "q=hello+world&lang=en", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			norm := engine.NormalizeInput(c.raw)
			_, score := eng.MatchRulesScored(norm)
			blocked := score >= eng.BlockThreshold()
			if blocked != c.block {
				t.Errorf("raw=%q normalized=%q score=%d blocked=%v want %v", c.raw, norm, score, blocked, c.block)
			}
		})
	}
}

func TestIsCompressedEncoding(t *testing.T) {
	for _, e := range []string{"gzip", "br", "deflate", "compress", "zstd", "GZIP", " gzip "} {
		if !engine.IsCompressedEncoding(e) {
			t.Errorf("isCompressedEncoding(%q) = false, want true", e)
		}
	}
	for _, e := range []string{"", "identity", "  "} {
		if engine.IsCompressedEncoding(e) {
			t.Errorf("isCompressedEncoding(%q) = true, want false", e)
		}
	}
}

// A request body larger than the inspection limit must be flagged (counter +
// corroborating signal), not silently allowed.
func TestOversizeBodyFlagged(t *testing.T) {
	before := bodyTruncatedCount.Load()
	big := strings.Repeat("A", maxBodyInspectSize+1024) // benign padding, over the limit
	// No "Allow: 204": Squid does not offer it for a body this size.
	req := &icap.Request{
		Method:  "REQMOD",
		Request: httptest.NewRequest("POST", "http://example.com/upload", strings.NewReader(big)),
		Header:  textproto.MIMEHeader{},
	}
	req.Request.Header.Set("Content-Type", "text/plain")
	w := &mockResponseWriter{}
	handleReqmod(w, req)

	if got := bodyTruncatedCount.Load(); got != before+1 {
		t.Errorf("bodyTruncatedCount = %d, want %d", got, before+1)
	}
	// Benign padding + the oversize signal alone must NOT block (signal < threshold).
	if resp, ok := w.resp.(*http.Response); ok && resp.StatusCode == http.StatusForbidden {
		t.Error("benign oversize body should not block on the oversize signal alone")
	}
	// It is passed through whole: the bytes past the inspection limit too.
	if _, ok := w.resp.(*http.Request); !ok || w.code != 200 {
		t.Fatalf("got ICAP %d with %T, want 200 carrying the request", w.code, w.resp)
	}
	if w.body.Len() != len(big) {
		t.Errorf("forwarded %d body bytes, want all %d", w.body.Len(), len(big))
	}
}

// A compressed text response is uninspectable; the WAF must count it and pass
// the response through (204) rather than scanning compressed bytes.
func TestRespmodCompressedIsUninspectable(t *testing.T) {
	before := respmodUninspectable.Load()
	resp := httptest.NewRecorder().Result()
	resp.Header.Set("Content-Type", "text/html")
	resp.Header.Set("Content-Encoding", "gzip")
	resp.Body = nopRC("\x1f\x8b\x08 compressed bytes here")
	req := &icap.Request{Response: resp}
	w := &mockResponseWriter{}
	handleRespmod(w, req)

	if w.code != 204 {
		t.Errorf("expected 204 passthrough, got %d", w.code)
	}
	if got := respmodUninspectable.Load(); got != before+1 {
		t.Errorf("respmodUninspectable = %d, want %d", got, before+1)
	}
}

// A response is skipped when its request went to a LAN host, as the request
// itself was: the router's own admin script, full of addresses, was blocked
// as a PII leak. The same body from a public host is still blocked.
func TestRespmodSkipsLANHosts(t *testing.T) {
	withEngine(t, engine.Config{BlockThreshold: 10, Heuristics: engine.HeuristicsFromEnv()})
	var body strings.Builder
	for i := 0; i < 10; i++ {
		fmt.Fprintf(&body, "contact%d@vendor.example ", i)
	}
	blocked := func(url string) bool {
		resp := httptest.NewRecorder().Result()
		resp.Header.Set("Content-Type", "text/html")
		resp.Body = nopRC(body.String())
		w := &mockResponseWriter{}
		handleRespmod(w, &icap.Request{Method: "RESPMOD", Request: httptest.NewRequest(http.MethodGet, url, nil), Response: resp, Header: squidHeader()})
		r, ok := w.resp.(*http.Response)
		return ok && r.StatusCode == http.StatusForbidden
	}
	if !blocked("http://shop.example.com/page") {
		t.Fatal("a public host's response with 10 addresses passed: the body no longer trips H3-PII, the test proves nothing")
	}
	for _, url := range []string{"http://192.168.0.1/webpages/js/chunk-vendors.js", "http://10.0.0.5/", "http://[fd00::1]/"} {
		if blocked(url) {
			t.Errorf("%s: blocked, want passed (a LAN host's response is not inspected)", url)
		}
	}
}
