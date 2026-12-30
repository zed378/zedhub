package abuse

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	agentctl "github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/localapi"
	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
	controllernetmap "github.com/zed378/zedhub/internal/controller/netmap"
	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/serve"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// AB-05: count package stacks rather than unrelated runtime/test goroutines.
// Keep the complete snapshot for a useful failure without a timing-only sleep.
func goroutineOwnershipSnapshot() (map[string]int, string) {
	buf := make([]byte, 64<<10)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, len(buf)*2)
	}
	counts := make(map[string]int)
	for _, stack := range strings.Split(string(buf), "\n\n") {
		for _, line := range strings.Split(stack, "\n") {
			if strings.HasPrefix(line, "github.com/zed378/zedhub/internal/agent/") ||
				strings.HasPrefix(line, "github.com/zed378/zedhub/internal/controller/") {
				pkg := strings.TrimPrefix(line, "github.com/zed378/zedhub/internal/")
				counts[strings.SplitN(pkg, ".", 2)[0]]++
				break
			}
		}
	}
	return counts, string(buf)
}

func requireOwnershipBaseline(t *testing.T, baseline map[string]int) {
	t.Helper()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		counts, stacks := goroutineOwnershipSnapshot()
		settled := true
		for pkg, count := range counts {
			if count > baseline[pkg] {
				settled = false
			}
		}
		if settled {
			return
		}
		select {
		case <-timer.C:
			t.Fatalf("AB-05: package goroutines did not return to baseline: before=%v after=%v\n%s", baseline, counts, stacks)
		case <-tick.C:
		}
	}
}

func ownershipJoin(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(2 * time.Second):
		t.Fatal("AB-05: component did not join")
		return nil
	}
}

func ownershipStarted(t *testing.T, ready <-chan struct{}) {
	t.Helper()
	select {
	case <-ready:
	case <-time.After(2 * time.Second):
		t.Fatal("AB-05: component did not start")
	}
}

func TestAB05_GoroutineOwnershipRuntimeAndManaged(t *testing.T) {
	for _, managed := range []bool{false, true} {
		name := "runtime"
		if managed {
			name = "managed"
		}
		t.Run(name, func(t *testing.T) {
			baseline, _ := goroutineOwnershipSnapshot()
			for range 3 {
				ctx, cancel := context.WithCancel(t.Context())
				t.Cleanup(cancel)
				clk := newABRuntimeClock(1000)
				inst := newABRuntimeInstaller(t, &abRuntimeFilter{}, &abRuntimeDataplane{}, &abRuntimeStore{}, clk)
				started := make(chan struct{})
				rt, err := agentruntime.New(agentruntime.Config{
					Keys:      abRuntimeKeyFunc(func(context.Context) ([32]byte, error) { return abRuntimeMachinePub(), nil }),
					Installer: inst, Netmaps: newABRuntimeReceiver(t, inst, clk),
					Control: abRuntimeSessionFunc(func(ctx context.Context) error {
						close(started)
						<-ctx.Done()
						return ctx.Err()
					}),
					LeaseCheckInterval: time.Millisecond, ShutdownTimeout: time.Second,
				})
				if err != nil {
					t.Fatal(err)
				}
				if managed {
					m, err := agentruntime.NewManaged(ctx, rt, abRuntimePrepareFunc(func(context.Context, string, string, []byte) error { return nil }))
					if err != nil {
						t.Fatal(err)
					}
					request, stop := context.WithTimeout(ctx, 50*time.Millisecond)
					err = m.Up(request, "", "", "")
					stop()
					if !errors.Is(err, agentruntime.ErrNotConnected) {
						t.Fatalf("closed-gate Up = %v", err)
					}
					ownershipStarted(t, started)
					shutdown, stop := context.WithTimeout(t.Context(), time.Second)
					err = m.Down(shutdown)
					stop()
					if err != nil {
						t.Fatal(err)
					}
				} else {
					done := make(chan error, 1)
					go func() { done <- rt.Run(ctx) }()
					ownershipStarted(t, started)
					cancel()
					if err := ownershipJoin(t, done); err != nil {
						t.Fatal(err)
					}
				}
				cancel()
				requireOwnershipBaseline(t, baseline)
			}
		})
	}
}

func TestAB05_GoroutineOwnershipHub(t *testing.T) {
	baseline, _ := goroutineOwnershipSnapshot()
	repo, err := sqlite.Open(t.Context(), sqlite.Config{Path: filepath.Join(t.TempDir(), "hub.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = repo.Close() }()
	for range 3 {
		started := make(chan struct{})
		hub, err := controllernetmap.NewHub(controllernetmap.HubConfig{
			Repo: repo, HistoryEpoch: 1,
			NewTicker: func(time.Duration) (<-chan time.Time, func()) {
				close(started)
				return make(chan time.Time), func() {}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		done := make(chan error, 1)
		go func() { done <- hub.Run(ctx) }()
		ownershipStarted(t, started)
		cancel()
		if err := ownershipJoin(t, done); !errors.Is(err, context.Canceled) {
			t.Fatalf("hub Run = %v", err)
		}
		requireOwnershipBaseline(t, baseline)
	}
}

type ownershipReadyWriter struct {
	once  sync.Once
	ready chan struct{}
}

func (w *ownershipReadyWriter) Write(b []byte) (int, error) {
	w.once.Do(func() { close(w.ready) })
	return len(b), nil
}

func TestAB05_GoroutineOwnershipControllerServe(t *testing.T) {
	baseline, _ := goroutineOwnershipSnapshot()
	pki := newSyntheticPKI(t, "controller.test")
	repo, err := sqlite.Open(t.Context(), sqlite.Config{Path: filepath.Join(t.TempDir(), "serve.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = repo.Close() }()
	for range 3 {
		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		out := &ownershipReadyWriter{ready: make(chan struct{})}
		done := make(chan error, 1)
		go func() {
			done <- serve.Run(ctx, serve.Config{
				ControllerID: "controller.test", Repo: repo,
				Pepper:       pepper.FromBytes([pepper.Size]byte{1}),
				Certificates: []tls.Certificate{pki.serverCert}, ListenAddr: "127.0.0.1:0",
				Stdout: out, Stderr: io.Discard,
			})
		}()
		ownershipStarted(t, out.ready)
		cancel()
		if err := ownershipJoin(t, done); err != nil {
			t.Fatal(err)
		}
		requireOwnershipBaseline(t, baseline)
	}
}

type ownershipBlockedHello struct {
	controlv1.UnimplementedControlServiceServer
	ready chan struct{}
}

func (s *ownershipBlockedHello) Connect(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
	if _, err := stream.Recv(); err != nil {
		return err
	}
	close(s.ready)
	<-stream.Context().Done()
	return stream.Context().Err()
}

func TestAB05_GoroutineOwnershipControlBlockedHandshake(t *testing.T) {
	baseline, _ := goroutineOwnershipSnapshot()
	pki := newSyntheticPKI(t, "controller.test")
	for range 3 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
			MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pki.serverCert},
		})))
		blocked := &ownershipBlockedHello{ready: make(chan struct{})}
		controlv1.RegisterControlServiceServer(server, blocked)
		t.Cleanup(server.Stop)
		serverDone := make(chan error, 1)
		go func() { serverDone <- server.Serve(ln) }()
		client, err := agentctl.NewClient(agentctl.ClientConfig{
			ControllerURL: "https://" + ln.Addr().String(), RootCAs: pki.caPool,
			Authenticator: newMockAgentAuth(t, abCtrlNetUUID, abCtrlNodeUUID), NetmapHandler: &mockAgentNetmap{},
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		done := make(chan error, 1)
		go func() { done <- client.Run(ctx) }()
		ownershipStarted(t, blocked.ready)
		cancel()
		if err := ownershipJoin(t, done); !errors.Is(err, context.Canceled) {
			t.Fatalf("client Run = %v", err)
		}
		server.Stop()
		if err := ownershipJoin(t, serverDone); err != nil {
			t.Fatal(err)
		}
		requireOwnershipBaseline(t, baseline)
	}
}

func TestAB05_GoroutineOwnershipLocalAPI(t *testing.T) {
	baseline, _ := goroutineOwnershipSnapshot()
	for range 3 {
		path := filepath.Join(t.TempDir(), "agent.sock")
		if runtime.GOOS == "windows" {
			path = `\\.\pipe\zedhub-abuse-` + time.Now().Format("150405.000000000")
		}
		server, err := localapi.NewServer(localapi.Config{Path: path, ReadDeadline: 100 * time.Millisecond},
			localapi.HandlerFunc(func(ctx context.Context, _ localapi.Request) (localapi.Response, error) {
				<-ctx.Done()
				return localapi.Response{}, ctx.Err()
			}))
		if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
			if err == nil {
				t.Fatal("unsupported local API accepted")
			}
			requireOwnershipBaseline(t, baseline)
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = server.Close() })
		err = server.Listen()
		if runtime.GOOS == "windows" {
			// Only an administrator can own the pipe, so both results are valid here.
			// The localapi tests cover idle clients of the pipe.
			_ = server.Close()
			requireOwnershipBaseline(t, baseline)
			continue
		}
		if os.Geteuid() != 0 {
			if err == nil {
				t.Fatal("unprivileged local API accepted")
			}
			requireOwnershipBaseline(t, baseline)
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		done := make(chan error, 1)
		go func() { done <- server.Serve(ctx) }()
		conn, err := net.DialTimeout("unix", path, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		// AB-05: an idle client must not retain the connection handler at stop.
		deadline := time.Now().Add(time.Second)
		for {
			_, stacks := goroutineOwnershipSnapshot()
			if strings.Contains(stacks, "localapi.(*Server).handle(") {
				break
			}
			if time.Now().After(deadline) {
				_ = conn.Close()
				t.Fatal("local API did not admit idle connection")
			}
			time.Sleep(time.Millisecond)
		}
		cancel()
		shutdown, stop := context.WithTimeout(t.Context(), time.Second)
		err = server.Shutdown(shutdown)
		stop()
		_ = conn.Close()
		if err != nil {
			t.Fatal(err)
		}
		if err := ownershipJoin(t, done); err != nil {
			t.Fatal(err)
		}
		requireOwnershipBaseline(t, baseline)
	}
}
