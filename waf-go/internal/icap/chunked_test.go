package icap

import (
	"errors"
	"io"
	"strings"
	"testing"
)

// Only the 0-length chunk ends a chunked body. A connection that ends before
// it cut the body short, and must read as an error: read as io.EOF, a body
// cut short passed for a whole one.
func TestChunkedReaderTellsACutBodyFromAWholeOne(t *testing.T) {
	for _, c := range []struct {
		name, in, want string
		err            error
	}{
		{"whole", "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n", "hello world", nil},
		{"ends inside a chunk", "5\r\nhello\r\n6\r\n wo", "hello wo", io.ErrUnexpectedEOF},
		{"ends before a chunk's CRLF", "5\r\nhello", "hello", io.ErrUnexpectedEOF},
		{"ends after a CR", "5\r\nhello\r", "hello", io.ErrUnexpectedEOF},
		{"ends between chunks", "5\r\nhello\r\n", "hello", io.ErrUnexpectedEOF},
		{"ends inside a size line", "5\r\nhello\r\n6", "hello", io.ErrUnexpectedEOF},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := io.ReadAll(newChunkedReader(strings.NewReader(c.in)))
			if string(got) != c.want {
				t.Errorf("read %q, want %q", got, c.want)
			}
			if !errors.Is(err, c.err) {
				t.Errorf("error %v, want %v", err, c.err)
			}
		})
	}
}
