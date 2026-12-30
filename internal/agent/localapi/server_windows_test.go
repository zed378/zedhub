//go:build windows

package localapi

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/zed378/zedhub/internal/cli/localclient"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/ipc/namedpipe"
)

func currentUser(t *testing.T) string {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return user.User.Sid.String()
}

// asOperator runs do as the account of the test, but without the rights that it
// has as an authenticated user. The access list of the pipe can so tell the
// server from an operator, although both are the same account.
func asOperator(t *testing.T, do func()) {
	t.Helper()
	var own, restricted, thread windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY|windows.TOKEN_ASSIGN_PRIMARY, &own); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = own.Close() }()
	sid, err := windows.CreateWellKnownSid(windows.WinAuthenticatedUserSid)
	if err != nil {
		t.Fatal(err)
	}
	disable := windows.SIDAndAttributes{Sid: sid}
	r, _, err := windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateRestrictedToken").Call(
		uintptr(own), 0, 1, uintptr(unsafe.Pointer(&disable)), 0, 0, 0, 0, uintptr(unsafe.Pointer(&restricted)))
	if r == 0 {
		t.Fatal(err)
	}
	defer func() { _ = restricted.Close() }()
	if err := windows.DuplicateTokenEx(restricted, windows.TOKEN_IMPERSONATE|windows.TOKEN_QUERY, nil, windows.SecurityImpersonation, windows.TokenImpersonation, &thread); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = thread.Close() }()
	runtime.LockOSThread()
	if err := windows.SetThreadToken(nil, thread); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := windows.RevertToSelf(); err != nil {
			panic(err) // The thread must not go back to other goroutines.
		}
		runtime.UnlockOSThread()
	}()
	do()
}

// serve starts a server for the account of the test, which need not be an
// administrator, and gives it the rights in access.
func serve(t *testing.T, access string, cfg Config, h HandlerFunc) string {
	t.Helper()
	cfg.Path = `\\.\pipe\zedhub-test-` + strings.ReplaceAll(t.Name(), "/", "-") + "-" + time.Now().Format("150405.000000000")
	s, err := NewServer(cfg, h)
	if err != nil {
		t.Fatal(err)
	}
	s.descriptor = "O:" + currentUser(t) + "D:P" + access
	if err := s.Listen(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Serve(context.Background()) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := errors.Join(s.Shutdown(ctx), <-done); err != nil {
			t.Error(err)
		}
	})
	return cfg.Path
}

func TestWindowsDefaultAccess(t *testing.T) {
	plain, err := newTransport("")
	if err != nil || plain.descriptor != "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)" {
		t.Fatalf("%q, %v", plain.descriptor, err)
	}
	if _, err := windows.SecurityDescriptorFromString(plain.descriptor); err != nil {
		t.Fatal(err)
	}
	if _, err := newTransport("zedhub-no-such-group"); err == nil {
		t.Fatal("accepted an unknown operator group")
	}
}

func TestAB20_AB21_WindowsOperatorPipe(t *testing.T) {
	const secret = "SYNTHETIC_SECRET_test"
	var logs bytes.Buffer
	var retained []byte
	// Authenticated users stand for the administrators, the account for an operator.
	path := serve(t, "(A;;FA;;;AU)"+operatorAccess+currentUser(t)+")", Config{Logger: slog.New(slog.NewTextHandler(&logs, nil))}, func(_ context.Context, req Request) (Response, error) {
		if req.Method == "status" {
			return Response{OK: true, Payload: []byte(`{"data":"` + strings.Repeat("x", 300_000) + `"}`)}, nil
		}
		retained = req.Payload
		if !bytes.Contains(retained, []byte(secret)) {
			t.Error("the handler got no credential")
		}
		panic(string(req.Payload))
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	asOperator(t, func() {
		// The real client refuses this pipe, because a normal account owns it.
		if _, err := (localclient.Client{}).Call(ctx, path, "status", struct{}{}); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("the client trusts the pipe of another account: %v", err)
		}
		localclient.TrustForTest(t)
		var client localclient.Client
		for range 3 { // The answer is larger than the buffer of the pipe.
			if got, err := client.Call(ctx, path, "status", struct{}{}); err != nil || len(got) < 300_000 {
				t.Fatalf("status: %d bytes, %v", len(got), err)
			}
		}
		_, err := client.Call(ctx, path, "up", map[string]string{"preauth_key": secret})
		var remote *localclient.RemoteError
		if !errors.As(err, &remote) || remote.Code != "INTERNAL" {
			t.Fatalf("panic: %v", err)
		}
		if strings.Contains(logs.String(), secret) || !strings.Contains(logs.String(), "local_handler_panic") {
			t.Fatal("wrong log of the panic")
		}
		if bytes.ContainsFunc(retained, func(r rune) bool { return r != 0 }) {
			t.Fatal("the credential stayed in memory")
		}

		// An operator must not be able to serve the pipe and collect the requests of
		// others: neither as a new pipe nor as one more instance.
		if ln, err := namedpipe.Listen(path); err == nil {
			_ = ln.Close()
			t.Fatal("created the pipe a second time")
		}
		name, err := windows.UTF16PtrFromString(path)
		if err != nil {
			t.Fatal(err)
		}
		h, err := windows.CreateNamedPipe(name, windows.PIPE_ACCESS_DUPLEX, 0, windows.PIPE_UNLIMITED_INSTANCES, 512, 512, 0, nil)
		if err == nil {
			_ = windows.CloseHandle(h)
			t.Fatal("an operator can serve the pipe")
		}
		if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			t.Fatalf("another instance: %v", err)
		}
	})
}

func TestAB20_WindowsPipeRefusesOthers(t *testing.T) {
	// The listener retains its rights; the restricted client has no allowed SID.
	path := serve(t, "(A;;FA;;;AU)", Config{}, func(context.Context, Request) (Response, error) {
		t.Error("a request of another user reached the agent")
		return Response{}, nil
	})
	localclient.TrustForTest(t)
	asOperator(t, func() {
		for _, method := range []string{"status", "metrics"} {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			_, err := localclient.Client{}.Call(ctx, path, method, struct{}{})
			cancel()
			if !errors.Is(err, os.ErrPermission) {
				t.Fatalf("%s: got %v", method, err)
			}
		}
	})
}

func TestAB20WindowsMetricsUsesOperatorPipe(t *testing.T) {
	path := serve(t, "(A;;FA;;;AU)"+operatorAccess+currentUser(t)+")", Config{}, func(_ context.Context, req Request) (Response, error) {
		if req.Method != "metrics" {
			t.Error("unexpected operation")
		}
		return Response{OK: true, Payload: []byte(`{"text":"zedhub_agent_gate_open 0\n"}`)}, nil
	})
	localclient.TrustForTest(t)
	asOperator(t, func() {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		payload, err := (localclient.Client{}).Call(ctx, path, "metrics", struct{}{})
		var got MetricsResult
		if err != nil || localclient.Decode(payload, &got) != nil || got.Text != "zedhub_agent_gate_open 0\n" {
			t.Fatal("authorized operator could not read metrics")
		}
	})
}

func TestAB04_WindowsSilentClientIsDropped(t *testing.T) {
	path := serve(t, "(A;;FA;;;"+currentUser(t)+")", Config{ReadDeadline: 100 * time.Millisecond, MaxConnections: 1}, func(context.Context, Request) (Response, error) {
		return Response{OK: true, Payload: []byte(`{}`)}, nil
	})
	silent, err := namedpipe.DialTimeout(path, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = silent.Close() }()
	if err := silent.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := silent.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the server kept a silent client: %d, %v", n, err)
	}
	localclient.TrustForTest(t)
	if _, err := (localclient.Client{}).Call(context.Background(), path, "status", struct{}{}); err != nil {
		t.Fatalf("the slot was not released: %v", err)
	}
}
