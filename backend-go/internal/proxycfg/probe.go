package proxycfg

import (
	"context"
	"net"
	"net/url"
	"time"
)

var probeDialer = &net.Dialer{Timeout: 1 * time.Second}

// ProbeProxy reports whether the proxy accepts TCP connections at proxyURL
// (e.g. http://proxy:3128). It opens a TCP connection and closes it without
// sending an HTTP request so Squid does not log a synthetic 400.
func ProbeProxy(ctx context.Context, proxyURL string) bool {
	u, err := url.Parse(proxyURL)
	if err != nil || u.Hostname() == "" {
		return false
	}
	port := u.Port()
	if port == "" {
		port = "3128"
	}
	conn, err := probeDialer.DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
