package diag

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"
)

// AB-21 / ADR-141: cancellation must fail closed without starting another read.
func TestAB21ScannerContextAlreadyCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := ScanForSecretPatternsContext(ctx, diagnosticUnexpectedReader{t})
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
		err := ScanForSecretPatternsContext(ctx, r)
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
	go func() { result <- ScanForSecretPatternsContext(ctx, r) }()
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
	defer r.Close()
	defer w.Close()
	result := make(chan error, 1)
	go func() { result <- ScanForSecretPatternsContext(ctx, r) }()
	select {
	case err := <-result:
		if err == nil || err.Error() != "read diagnostic output" {
			t.Fatalf("expired scan error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked read exceeded scanner context deadline")
	}
}

// AB-21 / ADR-141: legacy callers also receive the five-second initial-value bound.
func TestAB21ScannerWrapperDeadline(t *testing.T) {
	r, w := io.Pipe()
	defer r.Close()
	defer w.Close()
	result := make(chan error, 1)
	started := time.Now()
	go func() { result <- ScanForSecretPatterns(r) }()
	select {
	case err := <-result:
		if err == nil || err.Error() != "read diagnostic output" {
			t.Fatalf("expired wrapper scan error = %v", err)
		}
		if time.Since(started) < 5*time.Second {
			t.Fatal("wrapper expired before its initial-value deadline")
		}
	case <-time.After(8 * time.Second):
		t.Fatal("wrapper did not apply its scanner deadline")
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
		{"secret", strings.NewReader("password=fixture-value"), "diagnostic output contains 1 secret-like value(s)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ScanForSecretPatternsContext(context.Background(), tc.r)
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
