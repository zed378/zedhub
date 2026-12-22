package serve

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
)

// AB-21: a rejected read must clear its buffer.
func TestAB21_TLSReadFailureErasesBuffer(t *testing.T) {
	for _, tt := range []struct {
		name string
		size int
		err  error
	}{
		{"oversize", maxTLSFileBytes + 1, nil},
		{"read error", 32, errors.New("synthetic-tls-read-error")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			buffer := bytes.Repeat([]byte("x"), tt.size)
			data, err := finishTLSRead(buffer, tt.err)
			if data != nil || !errors.Is(err, store.ErrInvalidInput) {
				t.Fatal("rejected TLS read returned data or wrong error")
			}
			for _, b := range buffer {
				if b != 0 {
					t.Fatal("rejected TLS read retained key bytes")
				}
			}
		})
	}
}

type sliceRecorder struct {
	r    io.Reader
	seen [][]byte
}

func (s *sliceRecorder) Read(p []byte) (int, error) {
	n, err := s.r.Read(p[:min(len(p), 256)])
	s.seen = append(s.seen, p[:n])
	return n, err
}

func (*sliceRecorder) Close() error { return nil }

// AB-21: a growing read buffer would leave copies of a private key that the
// caller's clear cannot reach.
func TestAB21_TLSReadKeepsOneBuffer(t *testing.T) {
	r := &sliceRecorder{r: bytes.NewReader(bytes.Repeat([]byte("k"), 5000))}
	got, err := readTLSFileWithin(r, time.Minute)
	if err != nil || len(got) != 5000 {
		t.Fatalf("read = %d bytes, %v", len(got), err)
	}
	clear(got)
	for i, b := range r.seen {
		if bytes.IndexByte(b, 'k') >= 0 {
			t.Fatalf("read %d left key bytes outside the returned buffer", i)
		}
	}
}

// AB-05: enforce ADR-121 before a certificate parser consumes host input.
func TestAB05_TLSFileLimit(t *testing.T) {
	for _, size := range []int{65536, 65537} {
		path := filepath.Join(t.TempDir(), "cert.pem")
		input := bytes.Repeat([]byte("x"), size)
		if err := os.WriteFile(path, input, 0600); err != nil {
			t.Fatal(err)
		}
		got, err := ReadTLSFile(path)
		if size == 65536 {
			if err != nil || !bytes.Equal(got, input) {
				t.Fatalf("exact limit refused: %v", err)
			}
		} else if !errors.Is(err, store.ErrInvalidInput) || got != nil {
			t.Fatalf("oversize file not refused: bytes=%d err=%v", len(got), err)
		}
	}
}

// blockingReadCloser models a read that Close does not interrupt.
type blockingReadCloser struct{ release chan struct{} }

func (b blockingReadCloser) Read([]byte) (int, error) { <-b.release; return 0, io.EOF }
func (blockingReadCloser) Close() error               { return nil }

type stalledTLSFile struct{ blockingReadCloser }

func (f stalledTLSFile) Close() error {
	<-f.release
	return nil
}

func TestTLSDeadlineWithStalledClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := stalledTLSFile{blockingReadCloser{release: make(chan struct{})}}
		time.AfterFunc(2*tlsFileReadTimeout, func() { close(f.release) })
		defer func() { <-f.release }()
		start := time.Now()
		data, err := readTLSFileWithin(f, tlsFileReadTimeout)
		if data != nil || err != store.ErrInvalidInput {
			t.Fatal("timeout must reject TLS material with fixed error")
		}
		if elapsed := time.Since(start); elapsed != tlsFileReadTimeout {
			t.Fatalf("TLS timeout returned after %v, want %v", elapsed, tlsFileReadTimeout)
		}
	})
}

// ADR-141: a stuck read fails closed at the deadline without waiting for it.
func TestReadTLSFileTimeoutFailsClosed(t *testing.T) {
	r := blockingReadCloser{release: make(chan struct{})}
	defer close(r.release)
	start := time.Now()
	data, err := readTLSFileWithin(r, 10*time.Millisecond)
	if data != nil || !errors.Is(err, store.ErrInvalidInput) {
		t.Fatalf("timeout data=%v err=%v", data, err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("read was not bounded: %v", elapsed)
	}
}

func TestReadTLSFileWithinBoundary(t *testing.T) {
	for _, size := range []int{maxTLSFileBytes, maxTLSFileBytes + 1} {
		data, err := readTLSFileWithin(io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("x"), size))), time.Second)
		if size == maxTLSFileBytes && (err != nil || len(data) != size) {
			t.Fatal("boundary rejected")
		}
		if size > maxTLSFileBytes && (err == nil || data != nil) {
			t.Fatal("oversize accepted")
		}
	}
}
