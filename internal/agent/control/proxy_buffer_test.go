package control

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

type observedProxyReader struct {
	data      []byte
	err       error
	read      []byte
	reads     [][]byte
	chunkSize int
	zeroReads int
}

type observedProxyWriter struct {
	request []byte
	written []byte
	err     error
	short   bool
}

func (w *observedProxyWriter) Write(p []byte) (int, error) {
	w.request = p
	w.written = append([]byte(nil), p...)
	if w.short || w.err != nil {
		return len(p) / 2, w.err
	}
	return len(p), nil
}

func TestAB21_ProxyShortWriteWithoutError(t *testing.T) {
	request := []byte("CONNECT controller.example:443 HTTP/1.1\r\n\r\n")
	w := &observedProxyWriter{short: true}
	if err := writeProxyRequest(w, request); err != ErrProxyConnectFailed {
		t.Errorf("short CONNECT write returned %v, want ErrProxyConnectFailed", err)
	}
	if !bytes.Equal(request, make([]byte, len(request))) {
		t.Error("short CONNECT write retained request bytes")
	}
}

// AB-21: successful and failed CONNECT writes must erase the borrowed request.
func TestAB21_ProxyWriteClearsRequest(t *testing.T) {
	for _, failed := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "partial_failure"}[failed], func(t *testing.T) {
			request := []byte("CONNECT controller.example:443 HTTP/1.1\r\nProxy-Authorization: Basic synthetic\r\n\r\n")
			want := append([]byte(nil), request...)
			w := &observedProxyWriter{}
			if failed {
				w.err = errors.New("synthetic write failure")
			}
			err := writeProxyRequest(w, request)
			if failed && !errors.Is(err, ErrProxyConnectFailed) || !failed && err != nil {
				t.Fatal("unexpected CONNECT write result")
			}
			if !bytes.Equal(w.written, want) {
				t.Fatal("CONNECT request changed before write")
			}
			if !bytes.Equal(w.request, make([]byte, len(w.request))) {
				t.Fatal("CONNECT write retained credential bytes")
			}
		})
	}
}

func (r *observedProxyReader) Read(p []byte) (int, error) {
	if r.zeroReads > 0 {
		r.zeroReads--
		return 0, nil
	}
	if r.chunkSize > 0 && len(p) > r.chunkSize {
		p = p[:r.chunkSize]
	}
	n := copy(p, r.data)
	r.read = p[:n]
	r.reads = append(r.reads, r.read)
	r.data = r.data[n:]
	if len(r.data) > 0 {
		return n, nil
	}
	return n, r.err
}

// ADR-081/AB-21: failed reads must erase even bytes discarded before parsing.
func TestAB21_ProxyReadClearsRejectedBuffer(t *testing.T) {
	for _, tc := range []struct {
		name      string
		size      int
		err       error
		want      bool
		zeroReads int
	}{
		{name: "limit", size: 16, err: io.EOF, want: true},
		{name: "limit_plus_one", size: 17, err: io.EOF},
		{name: "empty", err: io.EOF, want: true},
		{name: "zero_progress", err: io.EOF, zeroReads: 1},
		{name: "empty_unexpected_eof", err: io.ErrUnexpectedEOF},
		{name: "partial_unexpected_eof", size: 8, err: io.ErrUnexpectedEOF},
		{name: "limit_unexpected_eof", size: 16, err: io.ErrUnexpectedEOF},
		{name: "partial_error", size: 8, err: errors.New("synthetic read failure")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &observedProxyReader{data: bytes.Repeat([]byte{'x'}, tc.size), err: tc.err, zeroReads: tc.zeroReads}
			data, err := readProxyFile(r, 16)
			if tc.want {
				if err != nil || !bytes.Equal(data, bytes.Repeat([]byte{'x'}, tc.size)) {
					t.Fatalf("bounded read rejected: length=%d err=%v", len(data), err)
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

// AB-21: buffer growth must not leave earlier allocations holding credentials.
func TestAB21_ProxyReadClearsAllReadBuffers(t *testing.T) {
	for _, tc := range []struct {
		name string
		size int
		err  error
		want bool
	}{
		{name: "success", size: 1024, err: io.EOF, want: true},
		{name: "oversized", size: 1025, err: io.EOF},
		{name: "partial_failure", size: 900, err: errors.New("synthetic read failure")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &observedProxyReader{data: bytes.Repeat([]byte{'x'}, tc.size), err: tc.err, chunkSize: 97}
			data, err := readProxyFile(r, 1024)
			if tc.want {
				if err != nil || len(data) != tc.size {
					t.Fatal("bounded credential read failed")
				}
				clear(data)
			} else if err == nil || data != nil {
				t.Fatal("rejected read returned credential data")
			}
			for _, read := range r.reads {
				if !bytes.Equal(read, make([]byte, len(read))) {
					t.Fatal("discarded read buffer retained credential bytes")
				}
			}
		})
	}
}

// AB-21: rejected credentials must not be copied into immutable strings.
func TestAB21_ProxyRejectsCredentialsBeforeCopy(t *testing.T) {
	for _, malformed := range []string{"missing_separator", "control_character"} {
		t.Run(malformed, func(t *testing.T) {
			data := bytes.Repeat([]byte{'x'}, maxProxyCredsBytes)
			if malformed == "control_character" {
				data[1], data[len(data)-1] = ':', '\t'
			}
			allocations := testing.AllocsPerRun(10, func() {
				creds, err := ParseProxyCredentials(data)
				if err == nil || creds != nil {
					t.Fatal("malformed credential accepted")
				}
			})
			if allocations != 0 {
				t.Fatal("rejected credentials allocated a secret copy")
			}
		})
	}
}
