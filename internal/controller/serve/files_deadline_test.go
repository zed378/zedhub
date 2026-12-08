package serve

import (
	"errors"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
)

// ADR-141, AB-05/AB-21: a stalled regular-file read must fail closed at
// the initial-value deadline, even if it later returns apparent success.
func TestAB05_AB21_TLSReadDeadline(t *testing.T) {
	for _, delay := range []time.Duration{10*time.Second - 1, 10 * time.Second, 10*time.Second + 1} {
		t.Run(delay.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := &delayedTLSReader{delay: delay}
				start := time.Now()
				data, err := readTLSFile(r)
				if delay < 10*time.Second {
					if err != nil || string(data) != "synthetic-tls-input" {
						t.Fatal("read before deadline failed")
					}
					return
				}
				if data != nil || err != store.ErrInvalidInput {
					t.Error("read at or above deadline must return only fixed error")
				}
				if elapsed := time.Since(start); elapsed != 10*time.Second {
					t.Errorf("read returned after %v, want initial-value deadline 10s", elapsed)
				}
				// Let the slow reader return; synctest then observes the worker's
				// exit, including erasure of the late private-material buffer.
				time.Sleep(time.Second)
				synctest.Wait()
				for _, b := range r.buffer {
					if b != 0 {
						t.Fatal("late read retained rejected TLS bytes")
					}
				}
			})
		})
	}
}

// ADR-141, AB-21: the reader seam preserves fixed errors and buffer clearing.
func TestAB21_TLSReaderFailure(t *testing.T) {
	r := &delayedTLSReader{err: errors.New("synthetic-private-path-and-error")}
	data, err := readTLSFile(r)
	if data != nil || err != store.ErrInvalidInput {
		t.Fatal("failed read must return only fixed error")
	}
	for _, b := range r.buffer {
		if b != 0 {
			t.Fatal("failed read retained rejected TLS bytes")
		}
	}
}

type delayedTLSReader struct {
	delay  time.Duration
	err    error
	buffer []byte
}

func (r *delayedTLSReader) Read(p []byte) (int, error) {
	time.Sleep(r.delay)
	n := copy(p, "synthetic-tls-input")
	r.buffer = p[:n]
	if r.err != nil {
		return n, r.err
	}
	return n, io.EOF
}
