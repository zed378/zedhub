//go:build linux || darwin

package localapi

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func metricsSocketPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	var pair [2]*net.UnixConn
	for i, fd := range fds {
		file := os.NewFile(uintptr(fd), "metrics-localapi-test")
		c, err := net.FileConn(file)
		_ = file.Close()
		if err != nil {
			t.Fatal(err)
		}
		pair[i] = c.(*net.UnixConn)
		t.Cleanup(func() { _ = c.Close() })
	}
	return pair[0], pair[1]
}

func TestAB20MetricsUsesSocketPeerCredentials(t *testing.T) {
	for _, allowed := range []bool{true, false} {
		t.Run(map[bool]string{true: "operator", false: "other-user"}[allowed], func(t *testing.T) {
			if !allowed && os.Geteuid() == 0 {
				t.Skip("root is authorized; run this subtest as an ordinary user")
			}
			server, client := metricsSocketPair(t)
			called := false
			s, err := NewServer(Config{}, HandlerFunc(func(_ context.Context, req Request) (Response, error) {
				called = true
				if req.Method != "metrics" {
					t.Error("wrong operation")
				}
				return Response{OK: true, Payload: []byte(`{"text":"zedhub_agent_gate_open 0\n"}`)}, nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			if allowed {
				s.groupGID = uint32(os.Getegid())
			} // #nosec G115 -- Linux effective GID is uint32 (AB-20).
			s.sem <- struct{}{}
			done := make(chan struct{})
			go func() { defer close(done); s.handle(t.Context(), server) }()
			if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			writeErr := WriteFrame(client, []byte(`{"version":1,"method":"metrics","payload":{}}`), MaxRequestBytes)
			wire, readErr := ReadFrame(client, MaxResponseBytes)
			<-done
			if allowed {
				var resp Response
				if writeErr != nil || readErr != nil || !called || json.Unmarshal(wire, &resp) != nil || !resp.OK {
					t.Fatal("operator could not read metrics through the shared handler")
				}
			} else if called || readErr == nil {
				t.Fatal("unauthorized metrics reached the handler")
			}
		})
	}
}

func TestAB20MetricsRejectsUncredentialedTransportBeforeRead(t *testing.T) {
	server, client := net.Pipe()
	defer func() { _ = client.Close() }()
	s, err := NewServer(Config{}, HandlerFunc(func(context.Context, Request) (Response, error) {
		t.Error("uncredentialed request reached the handler")
		return Response{}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	s.sem <- struct{}{}
	done := make(chan struct{})
	// Before the server starts: it may close the pipe at once, and a closed pipe
	// takes no deadline.
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	go func() { defer close(done); s.handle(t.Context(), server) }()
	if err := WriteFrame(client, []byte(`{"version":1,"method":"metrics","payload":{}}`), MaxRequestBytes); err == nil {
		t.Fatal("server read from an uncredentialed transport")
	}
	<-done
}
