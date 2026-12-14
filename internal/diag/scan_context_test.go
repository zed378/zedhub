package diag

import (
	"context"
	"io"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"
	"time"
)

// AB-21 / ADR-141: cancellation must fail closed without starting another read.
func TestAB21ScannerContextAlreadyCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := ScanForSecretPatterns(ctx, diagnosticUnexpectedReader{t})
	if err == nil || err.Error() != "read diagnostic output" {
		t.Fatalf("cancelled scan error = %v", err)
	}
}

type diagnosticUnexpectedReader struct{ t *testing.T }

func (r diagnosticUnexpectedReader) Read([]byte) (int, error) {
	r.t.Error("scanner read after cancellation")
	return 0, io.EOF
}

// AB-21 / ADR-141: a successful read at cancellation must not become success
// or start another read, even when it returns bytes along with EOF.
func TestAB21ScannerContextCancellationDuringRead(t *testing.T) {
	for _, eof := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		reads := 0
		r := diagnosticReadFunc(func(p []byte) (int, error) {
			reads++
			if reads > 1 {
				t.Error("scanner continued reading after cancellation")
				return 0, io.EOF
			}
			cancel()
			n := copy(p, "safe diagnostic")
			if eof {
				return n, io.EOF
			}
			return n, nil
		})
		err := ScanForSecretPatterns(ctx, r)
		if err == nil || err.Error() != "read diagnostic output" {
			t.Fatalf("scan cancelled during read error = %v", err)
		}
	}
}

type diagnosticReadFunc func([]byte) (int, error)

func (f diagnosticReadFunc) Read(p []byte) (int, error) { return f(p) }

// AB-21 / ADR-141: a reader that observes cancellation must release the scan.
func TestAB21ScannerContextCancelsBlockedReader(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &diagnosticCancelledReader{ctx: ctx, entered: make(chan struct{}), exited: make(chan struct{})}
	result := make(chan error, 1)
	go func() { result <- ScanForSecretPatterns(ctx, r) }()
	select {
	case <-r.entered:
	case <-time.After(time.Second):
		t.Fatal("scanner did not enter reader")
	}
	cancel()
	select {
	case err := <-result:
		if err == nil || err.Error() != "read diagnostic output" {
			t.Fatalf("cancelled scan error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("scanner did not stop on cancellation")
	}
	select {
	case <-r.exited:
	case <-time.After(time.Second):
		t.Fatal("reader did not exit on cancellation")
	}
}

type diagnosticCancelledReader struct {
	ctx             context.Context
	entered, exited chan struct{}
}

func (r *diagnosticCancelledReader) Read([]byte) (int, error) {
	close(r.entered)
	<-r.ctx.Done()
	close(r.exited)
	return 0, context.Canceled
}

// AB-21 / ADR-141: an in-flight Read cannot suppress the caller's deadline.
func TestAB21ScannerContextDeadlineBoundsBlockedRead(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	r, w := io.Pipe()
	defer func() { _ = r.Close() }()
	defer func() { _ = w.Close() }()
	result := make(chan error, 1)
	go func() { result <- ScanForSecretPatterns(ctx, r) }()
	select {
	case err := <-result:
		if err == nil || err.Error() != "read diagnostic output" {
			t.Fatalf("expired scan error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked read exceeded scanner context deadline")
	}
}

func TestAB21ScannerPartialRead(t *testing.T) {
	const input = "password=" + "fixture-value"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, cause := range []error{syscall.EINTR, syscall.EACCES, io.ErrUnexpectedEOF} {
		r := diagnosticReadFunc(func(p []byte) (int, error) {
			return copy(p, input), cause
		})
		if err := ScanForSecretPatterns(ctx, r); err == nil || err.Error() != "read diagnostic output" {
			t.Fatalf("scan with %v returned %v", cause, err)
		}
	}
	r := iotest.OneByteReader(strings.NewReader(input))
	if err := ScanForSecretPatterns(ctx, r); err == nil || err.Error() != "diagnostic output contains 1 secret-like value(s)" {
		t.Fatalf("one-byte reads returned %v", err)
	}
}

func TestAB21ScannerContextBoundaryAndFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		r    io.Reader
		want string
	}{
		{"at byte limit", strings.NewReader(strings.Repeat("x", maxDiagnosticBytes)), ""},
		{"above byte limit", strings.NewReader(strings.Repeat("x", maxDiagnosticBytes+1)), "diagnostic output exceeds 1048576 byte scan limit"},
		{"reader failure", diagnosticFailingReader{}, "read diagnostic output"},
		{"secret", strings.NewReader("password=" + "fixture-value"), "diagnostic output contains 1 secret-like value(s)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ScanForSecretPatterns(context.Background(), tc.r)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || err.Error() != tc.want {
				t.Fatalf("scan error = %v, want %q", err, tc.want)
			}
		})
	}
}
