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

// wireEnd is how the client ends the body after the preview.
type wireEnd int

const (
	endWhole         wireEnd = iota // every byte, then the last chunk
	endShortClean                   // half the bytes, then the last chunk
	endCloseMidChunk                // half the bytes inside a chunk, then the connection closes
)

// icapExchange sends one previewed transaction to handler and returns the
// raw reply. hdr is the encapsulated HTTP header, section "req" or "res".
func icapExchange(t *testing.T, handler func(icap.ResponseWriter, *icap.Request), method, section, hdr string, body []byte) []byte {
	t.Helper()
	return icapExchangeEnding(t, handler, method, section, hdr, body, endWhole)
}

// icapExchangeEnding is icapExchange with the body ended as end says: as
// Squid does when its origin drops the connection partway through.
func icapExchangeEnding(t *testing.T, handler func(icap.ResponseWriter, *icap.Request), method, section, hdr string, body []byte, end wireEnd) []byte {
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
		rest := body[wirePreview:]
		if end != endWhole {
			rest = body[wirePreview : len(body)/2]
		}
		for len(rest) > 0 {
			n := min(8192, len(rest))
			if _, err := fmt.Fprintf(c, "%x\r\n%s\r\n", n, rest[:n]); err != nil {
				sent <- err
				return
			}
			rest = rest[n:]
		}
		if end == endCloseMidChunk {
			// A chunk that promises 8192 bytes and carries 100.
			_, _ = fmt.Fprintf(c, "%x\r\n%s", 8192, body[len(body)/2:len(body)/2+100])
			sent <- c.(*net.TCPConn).CloseWrite()
			return
		}
		_, err := io.WriteString(c, "0\r\n\r\n")
		sent <- err
	}()

	reply, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("reading the reply: %v after %d bytes", err, len(reply))
	}
	if err := <-sent; err != nil && end == endWhole {
		t.Fatalf("sending the rest of the body: %v", err)
	}
	return reply
}

// encapsulatedBody parses the 200 and returns the HTTP message body it carries.
func encapsulatedBody(t *testing.T, reply []byte) []byte {
	t.Helper()
	_, got, err := parseReply(t, reply)
	if err != nil {
		t.Fatalf("reading the encapsulated body after %d bytes: %v", len(got), err)
	}
	return got
}

// parseReply parses the 200 and returns the encapsulated HTTP header, the
// body it carries, and the error that ended the body: nil only when the body
// closed with its last chunk.
func parseReply(t *testing.T, reply []byte) (string, []byte, error) {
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
	var hdr strings.Builder
	for { // encapsulated HTTP header
		l, err := r.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		hdr.WriteString(l)
		if l == "\r\n" {
			break
		}
	}
	got, err := io.ReadAll(httputil.NewChunkedReader(r))
	return hdr.String(), got, err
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
			reply := icapExchange(t, handleRespmod, "RESPMOD", "res", hdr, c.body)
			got := encapsulatedBody(t, reply)
			if !bytes.Equal(got, c.body) {
				t.Errorf("forwarded %d of %d bytes", len(got), len(c.body))
			}
			assertForwardsLength(t, reply, len(c.body))
		})
	}
}

func TestReqmodPassThroughOverTheWireForwardsAPreviewedBodyWhole(t *testing.T) {
	withEngine(t, engine.Config{BlockThreshold: 10})
	body := binaryBody(200000)
	// An upload to a LAN host is passed through before anything reads it.
	hdr := fmt.Sprintf("POST http://192.168.1.10/upload HTTP/1.1\r\nHost: 192.168.1.10\r\n"+
		"Content-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n", len(body))
	reply := icapExchange(t, handleReqmod, "REQMOD", "req", hdr, body)
	got := encapsulatedBody(t, reply)
	if !bytes.Equal(got, body) {
		t.Errorf("forwarded %d of %d bytes", len(got), len(body))
	}
	assertForwardsLength(t, reply, len(body))
}

// assertForwardsLength fails unless the encapsulated header keeps the
// message's Content-Length: without it a body cut short ends like a whole
// one for Squid and its client.
func assertForwardsLength(t *testing.T, reply []byte, n int) {
	t.Helper()
	hdr, _, _ := parseReply(t, reply)
	if want := fmt.Sprintf("\r\nContent-Length: %d\r\n", n); !strings.Contains(hdr, want) {
		t.Errorf("encapsulated header lost its Content-Length %d:\n%s", n, hdr)
	}
}

// When the origin drops the connection partway through a body, Squid 7.7
// ends the body it sends the WAF with the last chunk, early: only the
// Content-Length tells the cut. A connection that closes inside a chunk is
// the other way a body stops short. The reply must not end with its last
// chunk then. Ended cleanly, it was a whole response to Squid, which cached
// the part and served it as the file to every client after (an Ubuntu index
// cut at 272,000 of 363,112 bytes, and a 300,000-byte test file cut at
// 150,000, both TCP_MEM_HIT).
func TestPassThroughOverTheWireEndsACutBodyAsBroken(t *testing.T) {
	withEngine(t, engine.Config{BlockThreshold: 10})
	respHdr := func(ctype string, n int) string {
		return fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n", ctype, n)
	}
	reqHdr := func(n int) string {
		return fmt.Sprintf("POST http://192.168.1.10/upload HTTP/1.1\r\nHost: 192.168.1.10\r\n"+
			"Content-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n", n)
	}
	text := bytes.Repeat([]byte("<p>plain text the response rules read</p>\n"), 4000)
	bin := binaryBody(300000)
	for _, c := range []struct {
		name, method, section, hdr string
		handler                    func(icap.ResponseWriter, *icap.Request)
		body                       []byte
		end                        wireEnd
	}{
		{"binary, connection closed inside a chunk", "RESPMOD", "res", respHdr("application/octet-stream", len(bin)), handleRespmod, bin, endCloseMidChunk},
		{"binary, last chunk early", "RESPMOD", "res", respHdr("application/octet-stream", len(bin)), handleRespmod, bin, endShortClean},
		// A chunked origin response has no length to check the copy against:
		// only the connection ending inside a chunk tells the cut.
		{"binary without a length, connection closed inside a chunk", "RESPMOD", "res",
			"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n", handleRespmod, bin, endCloseMidChunk},
		// Text is read by the response inspection before the pass-through.
		{"text, connection closed inside a chunk", "RESPMOD", "res", respHdr("text/html", len(text)), handleRespmod, text, endCloseMidChunk},
		{"text, last chunk early", "RESPMOD", "res", respHdr("text/html", len(text)), handleRespmod, text, endShortClean},
		{"upload to a LAN host, connection closed inside a chunk", "REQMOD", "req", reqHdr(len(bin)), handleReqmod, bin, endCloseMidChunk},
		{"upload to a LAN host, last chunk early", "REQMOD", "req", reqHdr(len(bin)), handleReqmod, bin, endShortClean},
	} {
		t.Run(c.name, func(t *testing.T) {
			reply := icapExchangeEnding(t, c.handler, c.method, c.section, c.hdr, c.body, c.end)
			_, got, err := parseReply(t, reply)
			if err == nil {
				t.Fatalf("reply ended with its last chunk after %d of %d bytes: a cut body passed for a whole one", len(got), len(c.body))
			}
			if len(got) >= len(c.body) || !bytes.Equal(got, c.body[:len(got)]) {
				t.Errorf("forwarded %d bytes, want a prefix of the %d-byte body", len(got), len(c.body))
			}
		})
	}
}
