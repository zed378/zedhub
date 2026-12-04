//go:build linux

package abuse

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/localapi"
)

// TestAB20_LocalSocket_FilesystemBoundary covers the ADR-059 creation order on
// a real filesystem. It uses only a temporary directory.
func TestAB20_LocalSocket_FilesystemBoundary(t *testing.T) {
	requireRootLocalSocketTest(t)
	parent := t.TempDir()
	dir := filepath.Join(parent, "zedhub")
	path := filepath.Join(dir, "agent.sock")
	handler := localapi.HandlerFunc(func(context.Context, localapi.Request) (localapi.Response, error) {
		return localapi.Response{}, nil
	})
	newServer := func() *localapi.Server {
		s, err := localapi.NewServer(localapi.Config{Path: path}, handler)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	mode := func(p string) os.FileMode {
		info, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		return info.Mode()
	}

	first := newServer()
	if err := first.Listen(); err != nil {
		t.Fatal(err)
	}
	if got := mode(path); got&os.ModeSocket == 0 || got.Perm() != 0o600 {
		t.Fatalf("socket mode = %v", got)
	}
	if got := mode(dir).Perm(); got != 0o700 {
		t.Fatalf("directory mode = %v", got)
	}
	if err := newServer().Listen(); err == nil {
		t.Fatal("second daemon took a held lock")
	}
	if mode(path)&os.ModeSocket == 0 {
		t.Fatal("losing daemon touched the socket")
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("socket left after close: %v", err)
	}
	if got := mode(path + ".lock").Perm(); got != 0o600 {
		t.Fatalf("lock mode = %v", got)
	}

	target := filepath.Join(parent, "victim")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if err := newServer().Listen(); err == nil {
		t.Fatal("symlinked socket path accepted")
	}
	if b, err := os.ReadFile(target); err != nil || string(b) != "keep" {
		t.Fatal("symlink target changed")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}

	if err := syscall.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := newServer().Listen(); err == nil {
		t.Fatal("world-writable socket directory accepted")
	}
}

func TestAB20_LocalSocket_UnprivilegedUserDenied(t *testing.T) {
	requireRootLocalSocketTest(t)
	server, path, _ := startLocalSocketServer(t, localapi.Config{}, localapi.HandlerFunc(func(context.Context, localapi.Request) (localapi.Response, error) {
		return localapi.Response{Version: localapi.ProtocolVersion, OK: true, Payload: []byte(`{}`)}, nil
	}))
	_ = server
	runLocalSocketClient(t, path, "denied", 65534, 65534)
}

func TestAB20_LocalSocket_PeerCredGateAndSanitizedDenialLog(t *testing.T) {
	requireRootLocalSocketTest(t)
	var logs bytes.Buffer
	server, path, _ := startLocalSocketServer(t, localapi.Config{Logger: slog.New(slog.NewTextHandler(&logs, nil))}, localapi.HandlerFunc(func(context.Context, localapi.Request) (localapi.Response, error) {
		return localapi.Response{Version: localapi.ProtocolVersion, OK: true, Payload: []byte(`{}`)}, nil
	}))
	if err := os.Chmod(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	// Relax only the test socket's DAC mode to prove SO_PEERCRED is an
	// independent authorization gate (ADR-044, AB-20).
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	runLocalSocketClient(t, path, "denied", 65534, 65534)
	// Shutdown drains the handler that writes the log before the test reads it.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	output := logs.String()
	for _, field := range []string{"DET-09", "uid=65534", "gid=65534"} {
		if !strings.Contains(output, field) {
			t.Errorf("sanitized denial log missing %q: %s", field, output)
		}
	}
}

func TestAB20_LocalSocket_OperatorGroupAdmitted(t *testing.T) {
	requireRootLocalSocketTest(t)
	group, err := user.LookupGroupId("1")
	if err != nil {
		t.Skip("no non-root operator group is available for the peer-credential test")
	}
	server, path, _ := startLocalSocketServer(t, localapi.Config{OperatorGroup: group.Name}, localapi.HandlerFunc(func(context.Context, localapi.Request) (localapi.Response, error) {
		return localapi.Response{Version: localapi.ProtocolVersion, OK: true, Payload: []byte(`{"state":"running"}`)}, nil
	}))
	_ = server
	runLocalSocketClient(t, path, "allowed", 65534, 1)
}

func TestAB04_LocalSocket_ConcurrentClientFloodBounded(t *testing.T) {
	requireRootLocalSocketTest(t)
	entered := make(chan struct{}, 2)
	server, path, _ := startLocalSocketServer(t, localapi.Config{MaxConnections: 2, OperationDeadline: time.Minute}, localapi.HandlerFunc(func(context.Context, localapi.Request) (localapi.Response, error) {
		entered <- struct{}{}
		<-time.After(250 * time.Millisecond)
		return localapi.Response{Version: localapi.ProtocolVersion, OK: true, Payload: []byte(`{}`)}, nil
	}))
	clients := make([]*net.UnixConn, 0, 8)
	for range 8 {
		client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			continue
		}
		clients = append(clients, client)
		request, _ := json.Marshal(localapi.Request{Version: localapi.ProtocolVersion, Method: "status", Payload: []byte(`{}`)})
		_ = localapi.WriteFrame(client, request, localapi.MaxRequestBytes)
	}
	defer func() {
		for _, client := range clients {
			_ = client.Close()
		}
	}()
	for range 2 {
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("authorized flood did not reach the bounded handler pool")
		}
	}
	select {
	case <-entered:
		t.Fatal("handler pool exceeded its configured bound")
	case <-time.After(50 * time.Millisecond):
	}
	_ = server
}

func TestAB04_LocalSocket_SlowClientDeadline(t *testing.T) {
	requireRootLocalSocketTest(t)
	server, path, _ := startLocalSocketServer(t, localapi.Config{ReadDeadline: 100 * time.Millisecond}, localapi.HandlerFunc(func(context.Context, localapi.Request) (localapi.Response, error) {
		t.Fatal("slow client reached the operation handler")
		return localapi.Response{}, nil
	}))
	_ = server
	client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := client.Write([]byte{0, 0, 0, 20, '{'}); err != nil {
		t.Fatal(err)
	}
	if _, err := localapi.ReadFrame(client, localapi.MaxResponseBytes); err == nil {
		t.Fatal("slow client received a response after an incomplete request")
	}
}

func TestAB20_LocalSocket_ShutdownHonorsCallerDeadline(t *testing.T) {
	requireRootLocalSocketTest(t)
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	server, path, serveDone := startLocalSocketServer(t, localapi.Config{OperationDeadline: time.Minute}, localapi.HandlerFunc(func(context.Context, localapi.Request) (localapi.Response, error) {
		entered <- struct{}{}
		<-release
		return localapi.Response{Version: localapi.ProtocolVersion, OK: true, Payload: []byte(`{}`)}, nil
	}))
	client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	request, _ := json.Marshal(localapi.Request{Version: localapi.ProtocolVersion, Method: "status", Payload: []byte(`{}`)})
	if err := localapi.WriteFrame(client, request, localapi.MaxRequestBytes); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("handler did not start")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	err = server.Shutdown(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown error = %v, want deadline exceeded", err)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatal("Shutdown exceeded the caller's deadline by an unreasonable margin")
	}
	close(release)
	_ = client.Close()
	select {
	case <-serveDone: //nolint:errcheck // Only completion is asserted here.
	case <-time.After(time.Second):
		t.Fatal("serve loop did not stop after the stuck handler was released")
	}
}

func requireRootLocalSocketTest(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root is required to verify local socket ownership and peer credentials")
	}
}

func startLocalSocketServer(t *testing.T, cfg localapi.Config, handler localapi.Handler) (*localapi.Server, string, <-chan error) {
	t.Helper()
	parent := traversableTempDir(t)
	path := filepath.Join(parent, "zedhub", "agent.sock")
	cfg.Path = path
	server, err := localapi.NewServer(cfg, handler)
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Listen(); err != nil {
		t.Fatal(err)
	}
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- server.Serve(context.Background())
		close(serveDone) // A test may take the result before cleanup waits again.
	}()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
		select {
		case <-serveDone: //nolint:errcheck // Only completion is asserted here.
		case <-time.After(time.Second):
			t.Error("local socket Serve did not stop during cleanup")
		}
	})
	return server, path, serveDone
}

// traversableTempDir returns a directory that unprivileged test peers can enter;
// t.TempDir has a 0700 parent.
func traversableTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "zhls") // #nosec G301 -- mode widened below on purpose
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil { // #nosec G302 -- peers must traverse it
		t.Fatal(err)
	}
	return dir
}

func runLocalSocketClient(t *testing.T, path, mode string, uid, gid uint32) {
	t.Helper()
	// go test builds under a root-only directory, so the child runs from a copy.
	dir := traversableTempDir(t)
	binary, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(dir, "client.test")
	if err := os.WriteFile(child, binary, 0o755); err != nil { // #nosec G306 -- test binary for an unprivileged child
		t.Fatal(err)
	}
	if err := os.Chmod(child, 0o755); err != nil { // #nosec G302 -- see above
		t.Fatal(err)
	}
	command := exec.Command(child, "-test.run=^TestLocalSocketClientProcess$")
	command.Dir = dir
	command.Env = append(os.Environ(), "ZEDHUB_LOCALAPI_CHILD=1", "ZEDHUB_LOCALAPI_PATH="+path, "ZEDHUB_LOCALAPI_MODE="+mode)
	command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{gid}}}
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("local socket client (%s) failed: %v\n%s", mode, err, output)
	}
}

func TestLocalSocketClientProcess(t *testing.T) {
	if os.Getenv("ZEDHUB_LOCALAPI_CHILD") != "1" {
		return
	}
	conn, err := net.DialTimeout("unix", os.Getenv("ZEDHUB_LOCALAPI_PATH"), time.Second)
	if os.Getenv("ZEDHUB_LOCALAPI_MODE") == "denied" {
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		request, _ := json.Marshal(localapi.Request{Version: localapi.ProtocolVersion, Method: "status", Payload: []byte(`{}`)})
		_ = localapi.WriteFrame(conn, request, localapi.MaxRequestBytes)
		if _, err := localapi.ReadFrame(conn, localapi.MaxResponseBytes); err == nil {
			t.Fatal("denied peer received a local status response")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	request, _ := json.Marshal(localapi.Request{Version: localapi.ProtocolVersion, Method: "status", Payload: []byte(`{}`)})
	if err := localapi.WriteFrame(conn, request, localapi.MaxRequestBytes); err != nil {
		t.Fatal(err)
	}
	frame, err := localapi.ReadFrame(conn, localapi.MaxResponseBytes)
	if err != nil {
		t.Fatal(err)
	}
	var response localapi.Response
	if err := json.Unmarshal(frame, &response); err != nil || !response.OK {
		t.Fatalf("operator group response = %s (%v)", frame, err)
	}
}
