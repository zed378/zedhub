package serve

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"log"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

type loggingReadyWriter struct {
	once  sync.Once
	ready chan struct{}
}

func (w *loggingReadyWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.ready) })
	return len(p), nil
}

// AB-21/ADR-125: the composed controller owns every diagnostic destination,
// including when an injected event logger takes precedence over stderr.
func TestAB21_RunRoutesHTTPDiagnosticsThroughEvents(t *testing.T) {
	for _, destination := range []string{"stderr", "events", "disabled"} {
		t.Run(destination, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			repo, err := sqlite.Open(ctx, sqlite.Config{Path: filepath.Join(t.TempDir(), "controller.db")})
			if err != nil {
				t.Fatal("open test repository")
			}
			defer func() { _ = repo.Close() }()
			reservation, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal("reserve test address")
			}
			addr := reservation.Addr().String()
			_ = reservation.Close()
			var secret [pepper.Size]byte
			copy(secret[:], "synthetic-test-pepper-01234567890")
			var stderr, events, global bytes.Buffer
			previous := log.Writer()
			log.SetOutput(&global)
			defer log.SetOutput(previous)
			ready := &loggingReadyWriter{ready: make(chan struct{})}
			cfg := Config{ControllerID: "controller.test", Repo: repo,
				Pepper: pepper.FromBytes(secret), Certificates: []tls.Certificate{testServeCertificate(t)},
				ListenAddr: addr, Stdout: ready}
			switch destination {
			case "stderr":
				cfg.Stderr = &stderr
			case "events":
				cfg.Stderr = &stderr
				cfg.Events = NewEventLogger(&events)
			}
			done := make(chan error, 1)
			go func() { done <- Run(ctx, cfg) }()
			joined := false
			join := func() {
				if joined {
					return
				}
				cancel()
				if err := <-done; err != nil {
					t.Error("controller teardown failed")
				}
				joined = true
			}
			defer join()
			select {
			case <-ready.ready:
			case <-ctx.Done():
				t.Fatal("controller readiness timed out")
			}
			conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
			if err != nil {
				t.Fatal("connect to test controller")
			}
			defer func() { _ = conn.Close() }()
			if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal("set test connection deadline")
			}
			if _, err := io.WriteString(conn, "GET /synthetic-canary HTTP/1.1\r\nHost: synthetic.invalid\r\n\r\n"); err != nil {
				t.Fatal("inject non-TLS request")
			}
			if _, err := io.Copy(io.Discard, conn); err != nil {
				t.Fatal("wait for refused handshake to close")
			}
			join()
			if global.Len() != 0 {
				t.Fatal("controller HTTP diagnostic escaped to process-global logger")
			}
			var got string
			switch destination {
			case "stderr":
				got = stderr.String()
			case "events":
				got = events.String()
				if stderr.Len() != 0 {
					t.Fatal("injected events bypassed by stderr")
				}
			case "disabled":
				return
			}
			if strings.Count(got, "event=transport_error outcome=failure reason=failure") != 1 || strings.Contains(got, "synthetic") {
				t.Fatal("missing sanitized transport error in controller event destination")
			}
		})
	}
}
