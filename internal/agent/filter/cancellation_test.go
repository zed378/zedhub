package filter

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
)

// AB-05 / ADR-055: cancellation while waiting for another transaction must
// release the caller without overlapping writers or starting a subprocess.
func TestAB05_ManagerCanceledWaiter(t *testing.T) {
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	operations := []struct {
		name string
		run  func(context.Context, *nftManager) error
	}{
		{"ensure", func(ctx context.Context, m *nftManager) error { return m.EnsureClosedTable(ctx, false) }},
		{"close", func(ctx context.Context, m *nftManager) error { return m.CloseGate(ctx) }},
		{"refusal-close", func(ctx context.Context, m *nftManager) error { return m.CloseGateOnVersionRefusal(ctx) }},
		{"flush", func(ctx context.Context, m *nftManager) error { return m.FlushLiveSets(ctx) }},
		{"replace", func(ctx context.Context, m *nftManager) error { return m.ReplaceSets(ctx, admission.FilterPolicy{}) }},
		{"verify", func(ctx context.Context, m *nftManager) error {
			_, err := m.VerifyStaticSets(ctx, admission.FilterPolicy{}, "")
			return err
		}},
		{"open", func(ctx context.Context, m *nftManager) error { return m.OpenGate(ctx, time.Second) }},
		{"delete", func(ctx context.Context, m *nftManager) error { return m.DeleteTable(ctx) }},
	}
	for _, op := range operations {
		t.Run(op.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, err := newNFTManager(Config{InterfaceName: "zhlab-wg", NFTBinary: binary})
				if err != nil {
					t.Fatal(err)
				}
				owner := &heldDeadlineContext{Context: context.Background(), entered: make(chan struct{}), release: make(chan struct{})}
				ownerDone := make(chan error, 1)
				go func() { ownerDone <- m.EnsureClosedTable(owner, false) }()
				<-owner.entered
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				done := make(chan error, 1)
				go func() { done <- op.run(ctx, m) }()
				cancel()
				synctest.Wait()
				select {
				case err := <-done:
					if !errors.Is(err, context.Canceled) {
						t.Errorf("canceled waiter returned %v", err)
					}
				default:
					t.Error("canceled waiter blocked behind active transaction")
				}
				close(owner.release)
				if err := <-ownerDone; err != nil {
					t.Logf("owner finished with %v", err)
				}
				synctest.Wait()
			})
		})
	}
}

func TestAB10_ManagerSerializesTransactions(t *testing.T) {
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		m, err := newNFTManager(Config{InterfaceName: "zhlab-wg", NFTBinary: binary})
		if err != nil {
			t.Fatal(err)
		}
		first := &heldDeadlineContext{Context: context.Background(), entered: make(chan struct{}), release: make(chan struct{})}
		second := &heldDeadlineContext{Context: context.Background(), entered: make(chan struct{}), release: make(chan struct{})}
		done := make(chan error, 2)
		go func() { done <- m.EnsureClosedTable(first, false) }()
		<-first.entered
		go func() { done <- m.EnsureClosedTable(second, false) }()
		synctest.Wait()
		select {
		case <-second.entered:
			t.Error("second transaction overlapped its owner")
		default:
		}
		close(first.release)
		if err := <-done; err != nil {
			t.Logf("first finished with %v", err)
		}
		<-second.entered
		close(second.release)
		if err := <-done; err != nil {
			t.Logf("second finished with %v", err)
		}
	})
}

// Hold the first operation at deadline derivation, after serialization but
// before process start. Release supplies an expired deadline, so no nft runs.
type heldDeadlineContext struct {
	context.Context
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (c *heldDeadlineContext) Deadline() (time.Time, bool) {
	c.once.Do(func() { close(c.entered) })
	<-c.release
	return time.Now().Add(-time.Second), true
}

func (c *heldDeadlineContext) Done() <-chan struct{} { return c.release }

func (c *heldDeadlineContext) Err() error {
	select {
	case <-c.release:
		return context.DeadlineExceeded
	default:
		return nil
	}
}
