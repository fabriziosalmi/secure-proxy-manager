package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http/httputil"
	"strings"
	"testing"
	"time"

	"secure-proxy-waf/internal/engine"
	"secure-proxy-waf/internal/icap"
)

// Squid sends a preview of each body (icap_preview_size) and the rest only
// after the ICAP server answers "100 Continue". These tests speak that
// protocol over a real socket: the mock writer of passthrough_test.go hands
// the handler the whole body at once and cannot see when the 100 Continue is
// sent. Sent after the 200 had started, it landed inside the reply, Squid
// dropped the connection, and its client got the 1024-byte preview of a
// 470 KB download, logged as a 200.

const wirePreview = 1024

// icapExchange sends one previewed transaction to handler and returns the
// raw reply. hdr is the encapsulated HTTP header, section "req" or "res".
func icapExchange(t *testing.T, handler func(icap.ResponseWriter, *icap.Request), method, section, hdr string, body []byte) []byte {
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
	r := bufio.NewReader(c)

	encap := fmt.Sprintf("%s-hdr=0, %s-body=%d", section, section, len(hdr))
	if section == "res" {
		// A RESPMOD carries the request header too, as Squid sends it.
		reqHdr := "GET http://files.example.com/pkg.bin HTTP/1.1\r\nHost: files.example.com\r\n\r\n"
		encap = fmt.Sprintf("req-hdr=0, res-hdr=%d, res-body=%d", len(reqHdr), len(reqHdr)+len(hdr))
		hdr = reqHdr + hdr
	}
	fmt.Fprintf(c, "%s icap://127.0.0.1/waf ICAP/1.0\r\nHost: 127.0.0.1\r\nAllow: trailers\r\nPreview: %d\r\nEncapsulated: %s\r\n\r\n%s",
		method, wirePreview, encap, hdr)
	fmt.Fprintf(c, "%x\r\n%s\r\n0\r\n\r\n", wirePreview, body[:wirePreview])

	// The server must ask for the rest before anything else.
	line, err := r.ReadString('\n')
	if err != nil {
		t.Fatalf("reading the answer to the preview: %v", err)
	}
	if strings.TrimSpace(line) != "ICAP/1.0 100 Continue" {
		t.Fatalf("answer to the preview is %q, want ICAP/1.0 100 Continue before the reply", strings.TrimSpace(line))
	}
	if blank, _ := r.ReadString('\n'); blank != "\r\n" {
		t.Fatalf("100 Continue not followed by a blank line: %q", blank)
	}
	// The rest goes while the reply comes back, as with Squid: one side
	// writing it all before reading would fill both socket buffers. The last
	// chunk and its CRLF go in one write, as Squid sends them.
	sent := make(chan error, 1)
	go func() {
		for rest := body[wirePreview:]; len(rest) > 0; {
			n := min(8192, len(rest))
			if _, err := fmt.Fprintf(c, "%x\r\n%s\r\n", n, rest[:n]); err != nil {
				sent <- err
				return
			}
			rest = rest[n:]
		}
		_, err := io.WriteString(c, "0\r\n\r\n")
		sent <- err
	}()

	reply, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("reading the reply: %v after %d bytes", err, len(reply))
	}
	if err := <-sent; err != nil {
		t.Fatalf("sending the rest of the body: %v", err)
	}
	return reply
}

// encapsulatedBody parses the 200 and returns the HTTP message body it carries.
func encapsulatedBody(t *testing.T, reply []byte) []byte {
	t.Helper()
	r := bufio.NewReader(bytes.NewReader(reply))
	status, _ := r.ReadString('\n')
	if !strings.HasPrefix(status, "ICAP/1.0 200") {
		t.Fatalf("reply status %q, want ICAP/1.0 200", strings.TrimSpace(status))
	}
	for { // ICAP header
		l, err := r.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if l == "\r\n" {
			break
		}
	}
	for { // encapsulated HTTP header
		l, err := r.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if l == "\r\n" {
			break
		}
	}
	got, err := io.ReadAll(httputil.NewChunkedReader(r))
	if err != nil {
		t.Fatalf("reading the encapsulated body after %d bytes: %v", len(got), err)
	}
	return got
}

// binaryBody is n bytes no rule reads: a body the response inspection does
// not read itself, so nothing before the pass-through asks for the rest.
func binaryBody(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i/251)
	}
	return b
}

func TestRespmodPassThroughOverTheWireForwardsAPreviewedBodyWhole(t *testing.T) {
	withEngine(t, engine.Config{BlockThreshold: 10})
	for _, c := range []struct {
		name, ctype string
		body        []byte
	}{
		// Not text: EvaluateResponse leaves the body alone.
		{"binary", "application/octet-stream", binaryBody(481532)},
		// Compressed text: uninspectable, passed through unread.
		{"compressed text", "text/html\r\nContent-Encoding: gzip", binaryBody(70000)},
	} {
		t.Run(c.name, func(t *testing.T) {
			hdr := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n", c.ctype, len(c.body))
			got := encapsulatedBody(t, icapExchange(t, handleRespmod, "RESPMOD", "res", hdr, c.body))
			if !bytes.Equal(got, c.body) {
				t.Errorf("forwarded %d of %d bytes", len(got), len(c.body))
			}
		})
	}
}

func TestReqmodPassThroughOverTheWireForwardsAPreviewedBodyWhole(t *testing.T) {
	withEngine(t, engine.Config{BlockThreshold: 10})
	body := binaryBody(200000)
	// An upload to a LAN host is passed through before anything reads it.
	hdr := fmt.Sprintf("POST http://192.168.1.10/upload HTTP/1.1\r\nHost: 192.168.1.10\r\n"+
		"Content-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n", len(body))
	got := encapsulatedBody(t, icapExchange(t, handleReqmod, "REQMOD", "req", hdr, body))
	if !bytes.Equal(got, body) {
		t.Errorf("forwarded %d of %d bytes", len(got), len(body))
	}
}
