//go:build linux

package localapi

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// AB-04/AB-20: a caller that never reads must release its handler slot even
// when decoding fails before dispatch (P1-11 sections 09 and 15).
func TestAB04_ServerRejectWriteDeadline(t *testing.T) {
	for _, request := range []struct {
		name string
		body string
	}{
		{"invalid_request", `{"version":1,"method":"status","unexpected":true}`},
		{"unsupported_operation", `{"version":1,"method":"netcheck"}`},
	} {
		t.Run(request.name, func(t *testing.T) {
			fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
			if err != nil {
				t.Fatal(err)
			}
			connections := make([]*net.UnixConn, 0, 2)
			for _, fd := range fds {
				file := os.NewFile(uintptr(fd), "localapi-deadline-test")
				conn, err := net.FileConn(file)
				_ = file.Close()
				if err != nil {
					t.Fatal(err)
				}
				connections = append(connections, conn.(*net.UnixConn))
				t.Cleanup(func() { _ = conn.Close() })
			}
			server, client := connections[0], connections[1]
			if err := server.SetWriteBuffer(1024); err != nil {
				t.Fatal(err)
			}
			raw, err := server.SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			var fillErr error
			filled := false
			if err := raw.Control(func(fd uintptr) {
				// One-byte nonblocking sends leave no room even for the frame
				// header. This barrier avoids sleeps and kernel buffer guesses.
				for range 16384 {
					_, fillErr = unix.SendmsgN(int(fd), []byte{0}, nil, nil, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL)
					if errors.Is(fillErr, unix.EAGAIN) {
						filled = true
						return
					}
					if fillErr != nil {
						return
					}
				}
			}); err != nil {
				t.Fatal(err)
			}
			if !filled {
				t.Fatalf("could not fill socket buffer: %v", fillErr)
			}
			s, err := NewServer(Config{ReadDeadline: 25 * time.Millisecond}, HandlerFunc(func(context.Context, Request) (Response, error) {
				t.Error("rejected request reached dispatch")
				return Response{}, nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			s.groupGID = uint32(os.Getegid()) // #nosec G115 -- Linux effective GID is uint32 (AB-20).
			s.sem <- struct{}{}
			if err := client.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			// Queue the request before starting the short read deadline.
			if err := WriteFrame(client, []byte(request.body), MaxRequestBytes); err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() { defer close(done); s.handle(context.Background(), server) }()
			t.Cleanup(func() {
				_ = server.Close()
				<-done
			})
			select {
			case <-done:
				if len(s.sem) != 0 {
					t.Fatal("rejected request retained its handler slot")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("rejected request write did not stop at its deadline")
			}
		})
	}
}
