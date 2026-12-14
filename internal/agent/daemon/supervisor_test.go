package daemon

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
)

type supervisedOverlay struct {
	mu           sync.Mutex
	ups          int
	downs        int
	upCalled     chan struct{}
	downDeadline time.Time
	failDown     bool
	waitDown     bool
	upResult     error
	upRelease    <-chan struct{}
	upExited     chan struct{}
	downBeforeUp bool
	upContext    chan context.Context
}

func (o *supervisedOverlay) Up(ctx context.Context, _, _, _ string) error {
	o.mu.Lock()
	o.ups++
	o.mu.Unlock()
	if o.upContext != nil {
		o.upContext <- ctx
		<-ctx.Done()
		return ctx.Err()
	}
	if o.upCalled != nil {
		select {
		case o.upCalled <- struct{}{}:
		default:
		}
	}
	if o.upResult != nil {
		return o.upResult
	}
	if o.upRelease != nil {
		<-ctx.Done()
		<-o.upRelease
		close(o.upExited)
	}
	return ctx.Err()
}

// ADR-109: an in-flight automatic Up must not undo a successful local Down.
func TestAB10_SupervisorDownCancelsEnrolledStartup(t *testing.T) {
	overlay := &supervisedOverlay{upContext: make(chan context.Context, 1)}
	socket := &supervisedSocket{started: make(chan struct{}), exited: make(chan struct{})}
	supervisor, err := NewSupervisor(SupervisorConfig{Runtime: overlay, Socket: socket, Enrolled: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- supervisor.Run(ctx) }()
	startupCtx := <-overlay.upContext
	downErr := supervisor.Down(context.Background())
	startupCanceled := startupCtx.Err() != nil
	cancel()
	runErr := <-done
	if downErr != nil || runErr != nil {
		t.Fatalf("down=%v run=%v", downErr, runErr)
	}
	if !startupCanceled {
		t.Fatal("down left automatic startup admitted")
	}
}
func (o *supervisedOverlay) Down(ctx context.Context) error {
	if o.waitDown {
		<-ctx.Done()
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.downs++
	if o.upExited != nil {
		select {
		case <-o.upExited:
		default:
			o.downBeforeUp = true
		}
	}
	o.downDeadline, _ = ctx.Deadline()
	if o.failDown {
		return errors.New("SYNTHETIC_SECRET_cleanup")
	}
	return ctx.Err()
}

// AB-10: teardown cannot finish while an admitted Up can still publish work.
func TestAB10_SupervisorDrainsUpBeforeFinalTeardown(t *testing.T) {
	release := make(chan struct{})
	overlay := &supervisedOverlay{upCalled: make(chan struct{}, 1), upRelease: release, upExited: make(chan struct{})}
	socket := &supervisedSocket{started: make(chan struct{}), exited: make(chan struct{})}
	supervisor, err := NewSupervisor(SupervisorConfig{Runtime: overlay, Socket: socket})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- supervisor.Run(ctx) }()
	<-socket.started
	upDone := make(chan error, 1)
	go func() { upDone <- supervisor.Up(context.Background(), "", "", "") }()
	<-overlay.upCalled
	cancel()
	// Socket exit acknowledges process cancellation; release Up only after the
	// supervisor has begun shutdown, without mixing simulated and wall clocks.
	<-socket.exited
	close(release)
	if err := <-upDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Up = %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	overlay.mu.Lock()
	defer overlay.mu.Unlock()
	if overlay.downBeforeUp {
		t.Fatal("final teardown ran before the admitted Up drained")
	}
}

type supervisedSocket struct {
	started    chan struct{}
	exited     chan struct{}
	failListen bool
	failServe  bool
	release    <-chan struct{}
	mu         sync.Mutex
	closes     int
}

func (s *supervisedSocket) Listen() error {
	if s.failListen {
		return errors.New("SYNTHETIC_SECRET_listen")
	}
	return nil
}
func (s *supervisedSocket) Serve(ctx context.Context) error {
	close(s.started)
	defer close(s.exited)
	if s.failServe {
		return errors.New("SYNTHETIC_SECRET_serve")
	}
	if s.release != nil {
		<-s.release
		return nil
	}
	<-ctx.Done()
	return ctx.Err()
}
func (s *supervisedSocket) Close() error { s.mu.Lock(); defer s.mu.Unlock(); s.closes++; return nil }

func TestAB05_AB10_SupervisorPersistentSocket(t *testing.T) {
	for _, enrolled := range []bool{false, true} {
		t.Run(map[bool]string{false: "unenrolled", true: "enrolled"}[enrolled], func(t *testing.T) {
			overlay := &supervisedOverlay{upCalled: make(chan struct{}, 4)}
			socket := &supervisedSocket{started: make(chan struct{}), exited: make(chan struct{})}
			supervisor, err := NewSupervisor(SupervisorConfig{Runtime: overlay, Socket: socket, Enrolled: enrolled})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- supervisor.Run(ctx) }()
			<-socket.started
			if enrolled {
				<-overlay.upCalled
			}
			if err := supervisor.Down(context.Background()); err != nil {
				t.Fatal(err)
			}
			select {
			case <-socket.exited:
				t.Fatal("down stopped socket")
			default:
			}
			if err := supervisor.Up(context.Background(), "", "", ""); err != nil {
				t.Fatal(err)
			}
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			overlay.mu.Lock()
			ups, deadline := overlay.ups, overlay.downDeadline
			overlay.mu.Unlock()
			want := 1
			if enrolled {
				want = 2
			}
			if ups != want || deadline.IsZero() {
				t.Fatalf("ups=%d deadline=%v", ups, deadline)
			}
			if !errors.Is(supervisor.Up(context.Background(), "", "", ""), ErrSupervisorStopped) {
				t.Fatal("accepted up after stop")
			}
			if !errors.Is(supervisor.Run(context.Background()), ErrSupervisorStopped) {
				t.Fatal("supervisor reused")
			}
		})
	}
}

func TestAB21_SupervisorSanitizesFailures(t *testing.T) {
	for _, failure := range []string{"listen", "serve", "down"} {
		t.Run(failure, func(t *testing.T) {
			overlay := &supervisedOverlay{failDown: failure == "down"}
			socket := &supervisedSocket{started: make(chan struct{}), exited: make(chan struct{}), failListen: failure == "listen", failServe: failure == "serve"}
			supervisor, err := NewSupervisor(SupervisorConfig{Runtime: overlay, Socket: socket})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if failure == "down" {
				cancel()
			}
			err = supervisor.Run(ctx)
			if err == nil {
				t.Fatal("failure accepted")
			}
			if strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("dependency diagnostic leaked")
			}
			if failure == "down" && !errors.Is(err, ErrSupervisorShutdown) {
				t.Fatal(err)
			}
			if failure == "down" {
				socket.mu.Lock()
				closes := socket.closes
				socket.mu.Unlock()
				if closes != 0 {
					t.Fatal("released resources after failed overlay join")
				}
			}
			if failure != "down" && !errors.Is(err, ErrSocket) {
				t.Fatal(err)
			}
		})
	}
}

func TestADR145_SupervisorAllowsBothShutdownBudgets(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		overlay := &supervisedOverlay{waitDown: true}
		socket := &supervisedSocket{started: make(chan struct{}), exited: make(chan struct{})}
		s, err := NewSupervisor(SupervisorConfig{Runtime: overlay, Socket: socket, ShutdownTimeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- s.Run(ctx) }()
		<-socket.started
		start := time.Now()
		cancel()
		if err := <-done; !errors.Is(err, ErrSupervisorShutdown) {
			t.Fatalf("shutdown result = %v", err)
		}
		if got := time.Since(start); got != 2*time.Second {
			t.Fatalf("supervisor waited %v, want 2s", got)
		}
	})
}

func TestAB05_AB10_SupervisorShutdownDeadlineRetainsQuarantine(t *testing.T) {
	release := make(chan struct{})
	overlay := &supervisedOverlay{waitDown: true}
	socket := &supervisedSocket{started: make(chan struct{}), exited: make(chan struct{}), release: release}
	supervisor, err := NewSupervisor(SupervisorConfig{Runtime: overlay, Socket: socket, ShutdownTimeout: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- supervisor.Run(ctx) }()
	<-socket.started
	cancel()
	err = <-done
	// The same expired budget must bound the socket join, rather than starting
	// another timeout after Down has spent it (ADR-098, AB-05).
	if !errors.Is(err, ErrSupervisorShutdown) {
		t.Fatal(err)
	}
	socket.mu.Lock()
	closes := socket.closes
	socket.mu.Unlock()
	if closes != 0 {
		t.Fatal("closed resources over lingering worker")
	}
	if !errors.Is(supervisor.Run(context.Background()), ErrSupervisorStopped) {
		t.Fatal("replacement allowed")
	}
	close(release)
	<-socket.exited
}

func TestAB10_SupervisorNotConnectedKeepsServing(t *testing.T) {
	for _, startupErr := range []error{agentruntime.ErrNotConnected, agentruntime.ErrAlreadyRunning, context.Canceled} {
		t.Run(startupErr.Error(), func(t *testing.T) {
			overlay := &supervisedOverlay{upCalled: make(chan struct{}, 1), upResult: startupErr}
			socket := &supervisedSocket{started: make(chan struct{}), exited: make(chan struct{})}
			supervisor, err := NewSupervisor(SupervisorConfig{Runtime: overlay, Socket: socket, Enrolled: true})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- supervisor.Run(ctx) }()
			<-socket.started
			<-overlay.upCalled
			if err := supervisor.Down(context.Background()); err != nil {
				t.Fatal(err)
			}
			select {
			case <-socket.exited:
				t.Fatal("startup readiness ended socket")
			default:
			}
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}
