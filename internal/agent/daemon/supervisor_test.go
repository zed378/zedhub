package daemon

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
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
}

func (o *supervisedOverlay) Up(ctx context.Context, _, _, _ string) error {
	o.mu.Lock()
	o.ups++
	o.mu.Unlock()
	if o.upCalled != nil {
		select {
		case o.upCalled <- struct{}{}:
		default:
		}
	}
	if o.upResult != nil {
		return o.upResult
	}
	return ctx.Err()
}
func (o *supervisedOverlay) Down(ctx context.Context) error {
	if o.waitDown {
		<-ctx.Done()
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.downs++
	o.downDeadline, _ = ctx.Deadline()
	if o.failDown {
		return errors.New("SYNTHETIC_SECRET_cleanup")
	}
	return ctx.Err()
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
