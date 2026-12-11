package serve

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
)

// AB-21: check the final ReadAll buffer; Go may copy intermediate read buffers.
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
