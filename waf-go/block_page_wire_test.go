package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"secure-proxy-waf/internal/icap"
)

// pageExchange sends one REQMOD with no body to handler over a real ICAP
// socket and returns the raw reply.
func pageExchange(t *testing.T, handler func(icap.ResponseWriter, *icap.Request)) []byte {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	go func() { _ = icap.Serve(l, icap.HandlerFunc(handler)) }()

	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	hdr := "GET http://shop.example.com/item?id=1 HTTP/1.1\r\nHost: shop.example.com\r\n\r\n"
	fmt.Fprintf(c, "REQMOD icap://127.0.0.1/waf ICAP/1.0\r\nHost: 127.0.0.1\r\nAllow: 204, trailers\r\nEncapsulated: req-hdr=0, null-body=%d\r\n\r\n%s", len(hdr), hdr)
	reply, err := io.ReadAll(bufio.NewReader(c))
	if err != nil {
		t.Fatalf("reading the reply: %v after %d bytes", err, len(reply))
	}
	return reply
}

// The 403 and 503 pages reach the client: the page is in the ICAP body, whole,
// with the Content-Length that matches it. The WAF wrote only their header, so
// a blocked client got a 403 (or 503) with nothing in it.
func TestRefusalPagesReachTheClientOverTheWire(t *testing.T) {
	withFailOpen(t, false)
	for _, tc := range []struct {
		name, status, text string
		handler            func(icap.ResponseWriter, *icap.Request)
	}{
		{"block", "HTTP/1.1 403 Forbidden", "Request blocked by WAF.", func(w icap.ResponseWriter, _ *icap.Request) {
			sendBlockResponse(w, "SQL_INJECTION", 12, "evt-1")
		}},
		{"over budget", "HTTP/1.1 503 Service Unavailable", "The WAF is busy inspecting other requests.", func(w icap.ResponseWriter, req *icap.Request) {
			refuseOverBudget(w, req, "evt-2")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hdr, page, err := parseReply(t, pageExchange(t, tc.handler))
			if err != nil {
				t.Fatalf("the page did not end with its last chunk after %d bytes: %v", len(page), err)
			}
			if !strings.HasPrefix(hdr, tc.status+"\r\n") {
				t.Fatalf("encapsulated header starts %q, want %s", strings.SplitN(hdr, "\r\n", 2)[0], tc.status)
			}
			if !strings.Contains(string(page), tc.text) {
				t.Fatalf("page is %q (%d bytes), want it to say %q", page, len(page), tc.text)
			}
			resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(hdr)), nil)
			if err != nil {
				t.Fatalf("parsing the encapsulated header: %v", err)
			}
			if got := resp.Header.Get("Content-Length"); got != strconv.Itoa(len(page)) {
				t.Errorf("Content-Length %q for a %d-byte page", got, len(page))
			}
			if got := resp.Header.Get("Content-Type"); !strings.HasPrefix(got, "text/html") {
				t.Errorf("Content-Type %q, want text/html", got)
			}
		})
	}
}
