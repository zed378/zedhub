//go:build linux

package wg

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestAB21_WGErrorRedaction(t *testing.T) {
	const sentinel = "synthetic-private-uapi-value"
	err := safeWGError(fmt.Errorf("invalid key=value pair: private_key=%s", sentinel))
	if err == nil || strings.Contains(err.Error(), sentinel) {
		t.Fatal("wgctrl diagnostic disclosed UAPI input")
	}
	if err := safeWGError(unix.EPERM); !errors.Is(err, unix.EPERM) {
		t.Fatal("lost safe syscall classification")
	}
}

type blockingWG struct {
	started chan struct{}
	release chan struct{}
}

func (w *blockingWG) Close() error { return nil }
func (w *blockingWG) Device(string) (*wgtypes.Device, error) {
	return &wgtypes.Device{}, nil
}
func (w *blockingWG) ConfigureDevice(_ string, cfg wgtypes.Config) error {
	close(w.started)
	<-w.release
	if cfg.PrivateKey == nil || cfg.PrivateKey[0] != 1 {
		return errors.New("worker key copy changed")
	}
	return nil
}

func TestAB10_WGCancelBlocksApplyUntilIsolation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	fake := &blockingWG{started: make(chan struct{}), release: make(chan struct{})}
	m := &Manager{ctx: ctx, wgClient: fake}
	var key wgtypes.Key
	key[0] = 1
	result := make(chan error, 1)
	go func() { result <- m.wgConfigureLocked(wgtypes.Config{PrivateKey: &key}) }()
	<-fake.started
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, ErrOutcomeUnknown) || !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled configure: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("wgctrl cancellation blocked")
	}
	clear(key[:])
	close(fake.release)
	<-m.op.pending.done
	if err := m.op.pending.err; err != nil {
		t.Fatal(err)
	}
	if err := m.beginLocked(context.Background(), false); !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("late completion bypassed isolation: %v", err)
	}
	if err := m.beginLocked(context.Background(), true); err != nil {
		t.Fatalf("recovery forbidden: %v", err)
	}
}

func TestAB10_NetlinkPollCancellation(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fds[0]); _ = unix.Close(fds[1]) }()
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	if err := waitNetlink(ctx, fds[0], unix.POLLIN); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("blocked socket ignored deadline: %v", err)
	}
}

func FuzzNetlinkDump(f *testing.F) {
	f.Add(buildNetlinkMsg(unix.NLMSG_DONE, 0, 7, nil))
	f.Fuzz(func(t *testing.T, raw []byte) {
		reads := 0
		_, _ = readNetlinkDump(context.Background(), 7, true, func(buf []byte) (int, error) {
			reads++
			// Each read counts at least one header, so the message cap (AB-04) bounds reads.
			if reads > netlinkMaxMessages+1 {
				t.Fatal("unbounded dump")
			}
			return copy(buf, raw), nil
		})
	})
}
