//go:build linux || windows || darwin

package bootstrap

import (
	"context"
	"errors"
	"testing"

	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
)

type abandonPreparer struct{ ctx context.Context }

func (*abandonPreparer) PrepareUp(context.Context, string, string, []byte) error { return nil }
func (p *abandonPreparer) AbandonPending(ctx context.Context) error              { p.ctx = ctx; return ctx.Err() }

// ADR-117: the binding decorator must not erase optional preparer capabilities.
func TestAB01_BootstrapBindingPreservesAbandonment(t *testing.T) {
	p := &abandonPreparer{}
	wrapper := prepareAndBind{preparer: p, bind: func(context.Context) error { t.Fatal("abandonment bound an overlay"); return nil }}
	a, ok := any(wrapper).(agentruntime.PendingAbandoner)
	if !ok {
		t.Fatal("bootstrap hides pending abandonment")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := a.AbandonPending(ctx); !errors.Is(err, context.Canceled) || p.ctx != ctx {
		t.Fatal("context or error not preserved")
	}
	unsupported := prepareAndBind{preparer: machineOnlyPreparer{}}
	if err := any(unsupported).(agentruntime.PendingAbandoner).AbandonPending(t.Context()); err == nil {
		t.Fatal("unsupported preparer accepted abandonment")
	}
}

type machineOnlyPreparer struct{}

func (machineOnlyPreparer) PrepareUp(context.Context, string, string, []byte) error { return nil }
