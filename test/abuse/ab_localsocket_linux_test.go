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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/localapi"
	"github.com/zed378/zedhub/internal/cli"
	"golang.org/x/sys/unix"
)

func TestAB20_LocalSocket_NoNetworkListener(t *testing.T) {
	requireRootLocalSocketTest(t)
	before := localSocketDescriptors(t)
	_, path, _ := startLocalSocketServer(t, localapi.Config{}, localapi.HandlerFunc(func(context.Context, localapi.Request) (localapi.Response, error) {
		return localapi.Response{Version: localapi.ProtocolVersion, OK: true, Payload: []byte(`{"state":"down","controllerConnected":false,"nodeID":"","networkID":"","addresses":[],"gateOpen":false,"leaseExpires":0,"peers":[]}`)}, nil
	}))
	// AB-20: a usable local endpoint must not hide an additional network listener.
	var out, errout bytes.Buffer
	if code := (cli.Runner{Stdout: &out, Stderr: &errout}).Run(context.Background(), []string{"status", "--socket", path}); code != 0 {
		t.Fatalf("root status exit=%d stderr=%s", code, &errout)
	}
	listeners := 0
	for inode, socket := range localSocketDescriptors(t) {
		if _, existed := before[inode]; existed {
			continue
		}
		if socket.domain == unix.AF_INET || socket.domain == unix.AF_INET6 {
			t.Fatalf("local server opened an internet socket: domain=%d listening=%d", socket.domain, socket.listening)
		}
		if socket.domain == unix.AF_UNIX && socket.listening == 1 {
			listeners++
		}
	}
	if listeners != 1 {
		t.Fatalf("new Unix listeners=%d, want exactly one", listeners)
	}
}

type localSocketDescriptor struct {
	domain, listening int
}

func localSocketDescriptors(t *testing.T) map[string]localSocketDescriptor {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	sockets := make(map[string]localSocketDescriptor)
	for _, entry := range entries {
		name, err := os.Readlink(filepath.Join("/proc/self/fd", entry.Name()))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(name, "socket:[") {
			continue
		}
		fd, err := strconv.Atoi(entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		domain, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_DOMAIN)
		if errors.Is(err, unix.EBADF) {
			continue // AB-20: a completed client handler can close between snapshots.
		}
		if err != nil {
			t.Fatal(err)
		}
		listening, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ACCEPTCONN)
		if errors.Is(err, unix.EBADF) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		sockets[name] = localSocketDescriptor{domain: domain, listening: listening}
	}
	return sockets
}

func TestAB20_CLI_UnauthorizedCallerDenied(t *testing.T) {
	requireRootLocalSocketTest(t)
	// AB-20: execute the actual command binary, not an injected Caller or dialer.
	dir := traversableTempDir(t)
	binary := filepath.Join(dir, "zedhub")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	build := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-o", binary, "../../cmd/zedhub")
	build.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build CLI: %v\n%s", err, output)
	}
	if err := os.Chmod(binary, 0o755); err != nil { // #nosec G302 -- executable for the unprivileged AB-20 client
		t.Fatal(err)
	}
	var calls atomic.Int64
	_, path, _ := startLocalSocketServer(t, localapi.Config{}, localapi.HandlerFunc(func(context.Context, localapi.Request) (localapi.Response, error) {
		calls.Add(1)
		return localapi.Response{Version: localapi.ProtocolVersion, OK: true, Payload: []byte(`{"state":"down"}`)}, nil
	}))
	// AB-20: distinguish denied socket traversal from denied socket access.
	for _, boundary := range []string{"directory", "socket"} {
		t.Run(boundary, func(t *testing.T) {
			if boundary == "socket" {
				if err := os.Chmod(filepath.Dir(path), 0o755); err != nil { // #nosec G302 -- retain socket mode 0600 to isolate its DAC gate
					t.Fatal(err)
				}
			}
			for _, args := range [][]string{{"up"}, {"down"}, {"status"}, {"ping", "peer-test"}} {
				t.Run(args[0], func(t *testing.T) {
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					command := exec.CommandContext(ctx, binary, append(args, "--socket", path)...)
					command.Dir = dir
					command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{65534}}}
					var out, errout bytes.Buffer
					command.Stdout, command.Stderr = &out, &errout
					err := command.Run()
					var exit *exec.ExitError
					if !errors.As(err, &exit) || exit.ExitCode() != 3 {
						t.Fatalf("CLI permission denial: err=%v stderr=%s", err, &errout)
					}
					if out.Len() != 0 || !strings.Contains(errout.String(), "permission denied") {
						t.Fatalf("unexpected denied CLI output: stdout=%s stderr=%s", &out, &errout)
					}
				})
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("unprivileged CLI reached the daemon handler")
	}
}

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
	const (
		testUID   uint32 = 65534
		deniedGID uint32 = 65534
	)
	group, operatorGID := pickOperatorGroup(t, testUID, deniedGID)
	var (
		mu     sync.Mutex
		counts = make(map[string]int)
	)
	_, path, _ := startLocalSocketServer(t, localapi.Config{OperatorGroup: group.Name}, localapi.HandlerFunc(func(_ context.Context, req localapi.Request) (localapi.Response, error) {
		mu.Lock()
		counts[req.Method]++
		mu.Unlock()
		return localapi.Response{Version: localapi.ProtocolVersion, OK: true, Payload: []byte(`{"state":"running"}`)}, nil
	}))
	child := prepareLocalSocketClientBinary(t)

	allowed := []struct {
		name    string
		method  string
		payload string
	}{
		{name: "up", method: "up", payload: `{"network":"11111111-2222-4333-8444-555555555555"}`},
		{name: "down", method: "down", payload: `{}`},
		{name: "status", method: "status", payload: `{}`},
		{name: "ping", method: "ping", payload: `{"target":"peer-test"}`},
		{name: "netcheck", method: "netcheck", payload: `{}`},
	}
	rejected := []struct {
		name     string
		method   string
		payload  string
		wantCode string
	}{
		{name: "export_keys", method: "export_keys", payload: `{}`, wantCode: "INVALID_ARGUMENT"},
		{name: "empty", method: "", payload: `{}`, wantCode: "INVALID_ARGUMENT"},
		{name: "wrong_case_Status", method: "Status", payload: `{}`, wantCode: "INVALID_ARGUMENT"},
		{name: "wrong_case_UP", method: "UP", payload: `{}`, wantCode: "INVALID_ARGUMENT"},
		{name: "wrong_case_DOWN", method: "DOWN", payload: `{}`, wantCode: "INVALID_ARGUMENT"},
		{name: "wrong_case_PING", method: "PING", payload: `{"target":"peer-test"}`, wantCode: "INVALID_ARGUMENT"},
		{name: "wrong_case_NETCHECK", method: "NETCHECK", payload: `{}`, wantCode: "INVALID_ARGUMENT"},
	}

	for _, tc := range allowed {
		t.Run("operator_allowed/"+tc.name, func(t *testing.T) {
			runLocalSocketClient(t, path, "allowed", testUID, operatorGID,
				withLocalSocketBinary(child),
				withLocalSocketRequest(tc.method, tc.payload),
			)
		})
	}
	mu.Lock()
	for _, tc := range allowed {
		if got := counts[tc.method]; got != 1 {
			t.Errorf("allowed method %q reached handler %d times, want 1", tc.method, got)
		}
	}
	if len(counts) != len(allowed) {
		t.Errorf("unexpected methods reached handler: %v", counts)
	}
	mu.Unlock()

	for _, tc := range rejected {
		t.Run("operator_rejected/"+tc.name, func(t *testing.T) {
			runLocalSocketClient(t, path, "rejected", testUID, operatorGID,
				withLocalSocketBinary(child),
				withLocalSocketRequest(tc.method, tc.payload),
				withExpectedErrorCode(tc.wantCode),
			)
		})
	}
	for _, tc := range allowed {
		t.Run("without_group_denied/"+tc.name, func(t *testing.T) {
			runLocalSocketClient(t, path, "denied", testUID, deniedGID,
				withLocalSocketBinary(child),
				withLocalSocketRequest(tc.method, tc.payload),
			)
		})
	}
	for _, tc := range rejected {
		t.Run("without_group_denied/"+tc.name, func(t *testing.T) {
			runLocalSocketClient(t, path, "denied", testUID, deniedGID,
				withLocalSocketBinary(child),
				withLocalSocketRequest(tc.method, tc.payload),
			)
		})
	}

	mu.Lock()
	defer mu.Unlock()
	for _, tc := range allowed {
		if got := counts[tc.method]; got != 1 {
			t.Errorf("after rejected/denied matrix, method %q reached handler %d times, want 1", tc.method, got)
		}
	}
	for _, tc := range rejected {
		if got := counts[tc.method]; got != 0 {
			t.Errorf("forbidden/unknown method %q reached handler %d times, want 0", tc.method, got)
		}
	}
	if len(counts) != len(allowed) {
		t.Errorf("unexpected methods reached handler: %v", counts)
	}
}

// pickOperatorGroup finds any existing named non-root group that testUID does
// not already belong to via deniedGID or supplementary groups (AB-20).
func pickOperatorGroup(t *testing.T, testUID, deniedGID uint32) (*user.Group, uint32) {
	t.Helper()
	excluded := map[string]bool{
		"0": true,
		strconv.FormatUint(uint64(deniedGID), 10): true,
	}
	var username string
	if u, err := user.LookupId(strconv.FormatUint(uint64(testUID), 10)); err == nil {
		username = u.Username
		excluded[u.Gid] = true
		if gids, err := u.GroupIds(); err == nil {
			for _, g := range gids {
				excluded[g] = true
			}
		}
	}
	data, err := os.ReadFile("/etc/group")
	if err != nil {
		t.Fatalf("read /etc/group: %v", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 3 || fields[0] == "" {
			continue
		}
		name, gidStr := fields[0], fields[2]
		if excluded[gidStr] {
			continue
		}
		if username != "" && len(fields) >= 4 {
			listed := false
			for _, member := range strings.Split(fields[3], ",") {
				if strings.TrimSpace(member) == username {
					listed = true
					break
				}
			}
			if listed {
				continue
			}
		}
		parsed, err := strconv.ParseUint(gidStr, 10, 32)
		if err != nil || parsed == 0 {
			continue
		}
		g, err := user.LookupGroup(name)
		if err != nil || g.Gid != gidStr {
			continue
		}
		return g, uint32(parsed)
	}
	t.Fatalf("no existing named non-root operator group found in /etc/group (excluding uid %d groups and gid %d)", testUID, deniedGID)
	return nil, 0
}

// TestAB21_LocalSocket_ServerRedactsHandlerFailures checks that handler failure
// paths reached over a real Unix socket never echo synthetic credentials into
// response bytes or the server logger (AB-21).
//
// Known server limitations intentionally not triggered as crashing assertions:
// server_linux.go does not recover handler panics (a panic crashes the test
// process and prints the panic value to stderr) and does not re-sanitize raw
// Response.Error.Message values that bypass ErrorResponse; ErrorResponse itself
// only redacts messages matching a fixed keyword list.
func TestAB21_LocalSocket_ServerRedactsHandlerFailures(t *testing.T) {
	requireRootLocalSocketTest(t)
	preauthSuffix := "73a9c1"
	secretSuffix := "4b82e5"
	preauthKey := "zh_" + "preauth" + "_canary_" + preauthSuffix
	secretValue := "zh_" + "secret" + "_canary_" + secretSuffix
	payload, err := json.Marshal(localapi.UpRequest{
		NetworkID:  "11111111-2222-4333-8444-555555555555",
		PreauthKey: preauthKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	request, err := json.Marshal(localapi.Request{
		Version: localapi.ProtocolVersion,
		Method:  "up",
		Payload: payload,
	})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		handler func(context.Context, localapi.Request) (localapi.Response, error)
	}{
		{
			name: "error_return",
			handler: func(context.Context, localapi.Request) (localapi.Response, error) {
				return localapi.Response{}, errors.New("enroll failed: " + preauthKey + " " + secretValue)
			},
		},
		{
			name: "error_response",
			handler: func(context.Context, localapi.Request) (localapi.Response, error) {
				return localapi.ErrorResponse("INTERNAL", "enroll failed: "+preauthKey+" "+secretValue), nil
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			var calls atomic.Int64
			server, path, _ := startLocalSocketServer(t, localapi.Config{
				Logger: slog.New(slog.NewTextHandler(&logs, nil)),
			}, localapi.HandlerFunc(func(ctx context.Context, req localapi.Request) (localapi.Response, error) {
				calls.Add(1)
				return tc.handler(ctx, req)
			}))
			conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if err := localapi.WriteFrame(conn, request, localapi.MaxRequestBytes); err != nil {
				t.Fatal(err)
			}
			frame, err := localapi.ReadFrame(conn, localapi.MaxResponseBytes)
			if err != nil {
				t.Fatal(err)
			}
			var resp localapi.Response
			if err := json.Unmarshal(frame, &resp); err != nil {
				t.Fatalf("decode response %s: %v", frame, err)
			}
			if resp.OK || resp.Error == nil || resp.Error.Code != "INTERNAL" {
				t.Fatalf("response = %s, want INTERNAL error", frame)
			}
			if calls.Load() != 1 {
				t.Fatalf("handler calls = %d, want 1", calls.Load())
			}
			// Shutdown drains the handler goroutine before inspecting the log buffer.
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if err := server.Shutdown(ctx); err != nil {
				t.Fatalf("Shutdown: %v", err)
			}
			logOutput := logs.String()
			for _, canary := range []string{preauthKey, secretValue, preauthSuffix, secretSuffix} {
				if bytes.Contains(frame, []byte(canary)) {
					t.Errorf("response bytes leaked synthetic secret canary")
				}
				if strings.Contains(logOutput, canary) {
					t.Errorf("server log leaked synthetic secret canary")
				}
			}
		})
	}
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

type localSocketClientConfig struct {
	binary        string
	method        string
	hasMethod     bool
	payload       string
	hasPayload    bool
	wantErrorCode string
}

type localSocketClientOption func(*localSocketClientConfig)

func withLocalSocketBinary(binary string) localSocketClientOption {
	return func(c *localSocketClientConfig) {
		c.binary = binary
	}
}

func withLocalSocketRequest(method, payload string) localSocketClientOption {
	return func(c *localSocketClientConfig) {
		c.method = method
		c.hasMethod = true
		c.payload = payload
		c.hasPayload = true
	}
}

func withExpectedErrorCode(code string) localSocketClientOption {
	return func(c *localSocketClientConfig) {
		c.wantErrorCode = code
	}
}

func prepareLocalSocketClientBinary(t *testing.T) string {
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
	return child
}

func runLocalSocketClient(t *testing.T, path, mode string, uid, gid uint32, opts ...localSocketClientOption) {
	t.Helper()
	var cfg localSocketClientConfig
	for _, opt := range opts {
		opt(&cfg)
	}
	child := cfg.binary
	if child == "" {
		child = prepareLocalSocketClientBinary(t)
	}
	command := exec.Command(child, "-test.run=^TestLocalSocketClientProcess$")
	command.Dir = filepath.Dir(child)
	env := append(os.Environ(),
		"ZEDHUB_LOCALAPI_CHILD=1",
		"ZEDHUB_LOCALAPI_PATH="+path,
		"ZEDHUB_LOCALAPI_MODE="+mode,
	)
	if cfg.hasMethod {
		env = append(env, "ZEDHUB_LOCALAPI_METHOD="+cfg.method)
	}
	if cfg.hasPayload {
		env = append(env, "ZEDHUB_LOCALAPI_PAYLOAD="+cfg.payload)
	}
	if cfg.wantErrorCode != "" {
		env = append(env, "ZEDHUB_LOCALAPI_WANT_ERROR="+cfg.wantErrorCode)
	}
	command.Env = env
	command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{gid}}}
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("local socket client (%s) failed: %v\n%s", mode, err, output)
	}
}

func TestLocalSocketClientProcess(t *testing.T) {
	if os.Getenv("ZEDHUB_LOCALAPI_CHILD") != "1" {
		return
	}
	// LookupEnv distinguishes an intentionally empty method from an unset env var.
	method := "status"
	if v, ok := os.LookupEnv("ZEDHUB_LOCALAPI_METHOD"); ok {
		method = v
	}
	payload := `{}`
	if v, ok := os.LookupEnv("ZEDHUB_LOCALAPI_PAYLOAD"); ok {
		payload = v
	}
	mode := os.Getenv("ZEDHUB_LOCALAPI_MODE")
	wantErr := os.Getenv("ZEDHUB_LOCALAPI_WANT_ERROR")
	request, err := json.Marshal(localapi.Request{Version: localapi.ProtocolVersion, Method: method, Payload: []byte(payload)})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("unix", os.Getenv("ZEDHUB_LOCALAPI_PATH"), time.Second)
	switch mode {
	case "denied":
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		_ = localapi.WriteFrame(conn, request, localapi.MaxRequestBytes)
		if _, err := localapi.ReadFrame(conn, localapi.MaxResponseBytes); err == nil {
			t.Fatalf("denied peer received a local response for method %q", method)
		}
	case "rejected":
		if err != nil {
			t.Fatalf("rejected-method client failed to dial: %v", err)
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		if err := localapi.WriteFrame(conn, request, localapi.MaxRequestBytes); err != nil {
			t.Fatalf("write rejected method %q: %v", method, err)
		}
		frame, err := localapi.ReadFrame(conn, localapi.MaxResponseBytes)
		if err != nil {
			t.Fatalf("read rejected method %q response: %v", method, err)
		}
		var response localapi.Response
		if err := json.Unmarshal(frame, &response); err != nil {
			t.Fatalf("decode rejected method %q response %s: %v", method, frame, err)
		}
		if response.OK || response.Error == nil || (wantErr != "" && response.Error.Code != wantErr) {
			t.Fatalf("method %q response = %s, want error code %q", method, frame, wantErr)
		}
	default:
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		if err := localapi.WriteFrame(conn, request, localapi.MaxRequestBytes); err != nil {
			t.Fatal(err)
		}
		frame, err := localapi.ReadFrame(conn, localapi.MaxResponseBytes)
		if err != nil {
			t.Fatal(err)
		}
		var response localapi.Response
		if err := json.Unmarshal(frame, &response); err != nil || !response.OK {
			t.Fatalf("operator group response for %q = %s (%v)", method, frame, err)
		}
	}
}
