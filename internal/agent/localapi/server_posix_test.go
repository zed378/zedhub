//go:build linux || darwin

package localapi

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// AB-21: socketpair exercises dispatch and kernel credentials without requiring
// privileged socket-directory setup, so root and ordinary users run the test.
func TestAB21_ServerErasesDispatchedPayload(t *testing.T) {
	for _, outcome := range []string{"success", "error", "cancellation", "panic"} {
		t.Run(outcome, func(t *testing.T) {
			fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
			if err != nil {
				t.Fatal(err)
			}
			connections := make([]*net.UnixConn, 0, 2)
			for _, fd := range fds {
				f := os.NewFile(uintptr(fd), "localapi-test")
				conn, err := net.FileConn(f)
				_ = f.Close()
				if err != nil {
					t.Fatal(err)
				}
				connections = append(connections, conn.(*net.UnixConn))
				t.Cleanup(func() { _ = conn.Close() })
			}
			server, client := connections[0], connections[1]
			if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			var retained []byte
			var received bool
			var logs bytes.Buffer
			s, err := NewServer(Config{Logger: slog.New(slog.NewTextHandler(&logs, nil))}, HandlerFunc(func(ctx context.Context, req Request) (Response, error) {
				retained = req.Payload
				received = bytes.Contains(retained, []byte("SYNTHETIC_SECRET_test"))
				if outcome == "cancellation" {
					<-ctx.Done()
					return Response{}, ctx.Err()
				}
				if outcome == "panic" {
					panic(string(req.Payload))
				}
				if outcome == "error" {
					return Response{}, errors.New("enrollment failed")
				}
				return Response{OK: true, Payload: []byte(`{"state":"connected"}`)}, nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			// AB-20: authorize this actual process's primary group in the fixture.
			s.groupGID = uint32(os.Getegid()) // #nosec G115 -- Linux effective GID is uint32.
			s.sem <- struct{}{}
			done := make(chan struct{})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() { defer close(done); s.handle(ctx, server) }()
			body := []byte(`{"version":1,"method":"up","payload":{"preauth_key":"SYNTHETIC_SECRET_test"}}`)
			if err := WriteFrame(client, body, MaxRequestBytes); err != nil {
				t.Fatal(err)
			}
			if outcome == "cancellation" {
				cancel()
			}
			frame, err := ReadFrame(client, MaxResponseBytes)
			if err != nil {
				t.Fatal(err)
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("handler did not stop")
			}
			if outcome == "panic" && !bytes.Contains(frame, []byte("INTERNAL")) {
				t.Fatal("panic did not give an internal error response")
			}
			if panicked := bytes.Contains(logs.Bytes(), []byte("local_handler_panic")); panicked != (outcome == "panic") {
				t.Fatalf("panic event logged = %t", panicked)
			}
			if bytes.Contains(frame, []byte("SYNTHETIC_SECRET")) || bytes.Contains(logs.Bytes(), []byte("SYNTHETIC_SECRET")) {
				t.Fatal("credential left the server")
			}
			if !received {
				t.Fatal("handler did not receive the credential")
			}
			for _, b := range retained {
				if b != 0 {
					t.Fatal("server retained decoded credential payload after dispatch")
				}
			}
		})
	}
}
