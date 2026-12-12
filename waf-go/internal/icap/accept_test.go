package icap

import (
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
)

// failingListener gives each error in turn, then the last one again.
type failingListener struct {
	errs  []error
	calls int
}

func (l *failingListener) Accept() (net.Conn, error) {
	e := l.errs[min(l.calls, len(l.errs)-1)]
	l.calls++
	return nil, e
}

func (l *failingListener) Close() error   { return nil }
func (l *failingListener) Addr() net.Addr { return &net.TCPAddr{} }

func acceptError(errno syscall.Errno) error {
	return &net.OpError{Op: "accept", Net: "tcp", Err: os.NewSyscallError("accept4", errno)}
}

// The WAF exits when Serve returns. Running out of file descriptors for a moment
// must not do that: Squid then refuses every request until the container is back.
func TestServeSurvivesATemporaryAcceptError(t *testing.T) {
	l := &failingListener{errs: []error{acceptError(syscall.EMFILE), acceptError(syscall.ENFILE), net.ErrClosed}}
	if err := (&Server{}).Serve(l); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Serve returned %v, want it to go on until the listener is closed", err)
	}
	if l.calls != 3 {
		t.Fatalf("Accept was called %d times, want 3", l.calls)
	}
}

// An error that cannot pass ends Serve at once, so the container restarts.
func TestServeReturnsAPermanentAcceptError(t *testing.T) {
	l := &failingListener{errs: []error{acceptError(syscall.EINVAL), net.ErrClosed}}
	if err := (&Server{}).Serve(l); !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("Serve returned %v, want EINVAL", err)
	}
	if l.calls != 1 {
		t.Fatalf("Accept was called %d times, want 1", l.calls)
	}
}
