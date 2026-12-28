package handlers

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

// serveFeed serves handler on loopback and points downloadClient at it,
// counting the requests that reach it.
func serveFeed(t *testing.T, handler func(w http.ResponseWriter, n int32)) (url string, requests *atomic.Int32) {
	t.Helper()
	requests = new(atomic.Int32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		handler(w, requests.Add(1))
	}))
	t.Cleanup(srv.Close)
	orig := downloadClient
	downloadClient = srv.Client
	t.Cleanup(func() { downloadClient = orig })
	return srv.URL + "/feed.txt", requests
}

// Measured on v3.45.4: a 100,737,884-byte list imported by URL was
// downloaded three times, answered 400 after 162 s, and the client got no
// answer at all, the server's 60 s WriteTimeout having passed. A list above
// the cap is now a 413 at the first attempt.
func TestAListAboveTheImportCapIsRefusedWith413AtTheFirstAttempt(t *testing.T) {
	t.Run("announced by Content-Length", func(t *testing.T) {
		url, requests := serveFeed(t, func(w http.ResponseWriter, _ int32) {
			w.Header().Set("Content-Length", strconv.FormatInt(maxImportSize+1, 10))
			w.WriteHeader(http.StatusOK)
		})
		_, status, detail := downloadImport(url)
		if status != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d %q, want 413", status, detail)
		}
		if want := strconv.FormatInt(maxImportSize+1, 10) + " bytes, above the 32 MB import cap"; !strings.Contains(detail, want) {
			t.Errorf("detail %q does not say %q", detail, want)
		}
		if n := requests.Load(); n != 1 {
			t.Errorf("the list was requested %d times, want 1", n)
		}
	})

	t.Run("found while reading a body of unknown size", func(t *testing.T) {
		chunk := []byte(strings.Repeat("a.example.com\n", 4096))
		url, requests := serveFeed(t, func(w http.ResponseWriter, _ int32) {
			// Flushing before the end makes the body chunked: no Content-Length.
			for sent := int64(0); sent <= maxImportSize; sent += int64(len(chunk)) {
				if _, err := w.Write(chunk); err != nil {
					return
				}
				w.(http.Flusher).Flush()
			}
		})
		_, status, detail := downloadImport(url)
		if status != http.StatusRequestEntityTooLarge || detail != "the list at the URL is larger than the 32 MB import cap" {
			t.Fatalf("status = %d %q, want 413 naming the cap", status, detail)
		}
		if n := requests.Load(); n != 1 {
			t.Errorf("the list was requested %d times, want 1", n)
		}
	})
}

// A failure that can pass is still retried: only the size refusal is final.
func TestAFailedListDownloadIsStillRetried(t *testing.T) {
	url, requests := serveFeed(t, func(w http.ResponseWriter, n int32) {
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("a.example.com\n"))
	})
	content, status, detail := downloadImport(url)
	if status != 0 || content != "a.example.com\n" {
		t.Fatalf("got %q, status %d %q; want the list after a retry", content, status, detail)
	}
	if n := requests.Load(); n != 2 {
		t.Errorf("the list was requested %d times, want 2", n)
	}
}
