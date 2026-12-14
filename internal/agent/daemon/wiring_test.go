package daemon

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/install"
	"github.com/zed378/zedhub/internal/agent/runtime"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

type fakeParts struct {
	mu     sync.Mutex
	events []string
	fail   string
	cancel context.CancelFunc
}

func (f *fakeParts) record(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, s)
}

func (f *fakeParts) recorded() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.events)
}

func (f *fakeParts) step(s string) error {
	f.record(s)
	if f.fail == s {
		return errors.New("SYNTHETIC_SECRET_dependency")
	}
	return nil
}
func (f *fakeParts) LoadMachinePublicKey(context.Context) ([32]byte, error) {
	return [32]byte{1}, f.step("keys")
}
func (f *fakeParts) Start(context.Context, [32]byte) error    { return f.step("closed") }
func (f *fakeParts) CheckLease(context.Context) (bool, error) { return false, nil }
func (f *fakeParts) Status() install.Status                   { return install.Status{} }
func (f *fakeParts) Down(context.Context) error               { return f.step("down") }
func (f *fakeParts) Run(ctx context.Context) error {
	if err := f.step("control"); err != nil {
		return err
	}
	f.cancel()
	<-ctx.Done()
	return ctx.Err()
}

type fakeMaps struct{}

func (fakeMaps) CheckLease(context.Context) bool { return true }
func (fakeMaps) SeedRevisionFloor(uint64) error  { return nil }
func (fakeMaps) BuildSubscribeRequest(context.Context, controlproto.ProtocolVersion) (*controlv1.SubscribeNetmapRequest, error) {
	return nil, nil
}
func (fakeMaps) HandleNetmap(context.Context, *controlv1.NetmapEnvelope) error { return nil }

type fakeSocket struct{ f *fakeParts }

func (s fakeSocket) Listen() error                   { return s.f.step("listen") }
func (s fakeSocket) Serve(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
func (s fakeSocket) Close() error                    { return s.f.step("socket-close") }

func TestAB10_AB21_StartupAndFailureOrder(t *testing.T) {
	for _, fail := range []string{"", "keys", "closed", "listen", "control", "down", "socket-close"} {
		t.Run(fail, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f := &fakeParts{fail: fail, cancel: cancel}
			cfg := runtime.Config{Keys: f, Installer: f, Control: f, Netmaps: fakeMaps{}, LeaseCheckInterval: time.Hour, ShutdownTimeout: time.Second}
			err := Run(ctx, cfg, fakeSocket{f})
			if fail == "" && err != nil {
				t.Fatal(err)
			}
			if fail != "" && err == nil {
				t.Fatal("failure accepted")
			}
			if err != nil && err.Error() == "SYNTHETIC_SECRET_dependency" {
				t.Fatal("dependency diagnostic leaked")
			}
			want := []string{"keys", "closed", "listen", "control", "down", "socket-close"}
			switch fail {
			case "keys":
				want = []string{"keys", "down"}
			case "closed":
				want = []string{"keys", "closed", "down"}
			case "listen":
				want = []string{"keys", "closed", "listen", "down", "socket-close"}
			}
			if !reflect.DeepEqual(f.events, want) {
				t.Fatalf("events %v, want %v", f.events, want)
			}
		})
	}
}
