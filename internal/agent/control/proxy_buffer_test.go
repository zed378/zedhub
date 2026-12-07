package control

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

type observedProxyReader struct {
	data []byte
	err  error
	read []byte
}

func (r *observedProxyReader) Read(p []byte) (int, error) {
	n := copy(p, r.data)
	r.read = p[:n]
	r.data = r.data[n:]
	return n, r.err
}

// ADR-081/AB-21: failed reads must erase even bytes discarded before parsing.
func TestAB21_ProxyReadClearsRejectedBuffer(t *testing.T) {
	for _, tc := range []struct {
		name string
		size int
		err  error
		want bool
	}{
		{name: "limit", size: 16, err: io.EOF, want: true},
		{name: "limit_plus_one", size: 17, err: io.EOF},
		{name: "partial_error", size: 8, err: errors.New("synthetic read failure")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &observedProxyReader{data: bytes.Repeat([]byte{'x'}, tc.size), err: tc.err}
			data, err := readProxyFile(r, 16)
			if tc.want {
				if err != nil || !bytes.Equal(data, bytes.Repeat([]byte{'x'}, 16)) {
					t.Fatalf("limit-sized read rejected: length=%d err=%v", len(data), err)
				}
				clear(data)
				return
			}
			if err == nil || data != nil {
				t.Fatal("failed or oversized read returned credential data")
			}
			if !bytes.Equal(r.read, make([]byte, tc.size)) {
				t.Fatal("rejected credential bytes were not cleared")
			}
		})
	}
}
