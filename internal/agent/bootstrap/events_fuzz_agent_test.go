//go:build linux || windows || darwin

package bootstrap

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/install"
	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
)

// AB-21: classifiers consume arbitrary labels and error text but may emit only
// fixed categories. Input length must never increase event output length.
func FuzzAgentEventFields(f *testing.F) {
	f.Add("config", "connected", "apply_failed", "synthetic diagnostic")
	f.Add("\nforged=true", "\x00", "unknown", strings.Repeat("x", 4097))
	f.Fuzz(func(t *testing.T, phase, state, reason, diagnostic string) {
		var out bytes.Buffer
		events := NewEventLogger(&out)
		err := errors.New("SYNTHETIC_U207_DIAGNOSTIC:" + diagnostic)
		events.Startup(phase, err)
		events.Control(control.ClientStatus{State: control.ClientState(state)})
		events.Gate(install.Status{}, reason)
		events.Apply(err)
		ctx, cancel := context.WithCancelCause(t.Context())
		cancel(err)
		a := observedApplier{ViewApplier: canceledCauseApplier{}, status: func() install.Status { return install.Status{} }, events: events}
		if applyErr := a.ApplyView(ctx, agentnetmap.CandidateView{}); !errors.Is(applyErr, context.Canceled) {
			t.Fatal("apply result changed")
		}
		if out.Len() > 2048 || strings.Count(out.String(), "\n") != 5 || strings.Contains(out.String(), "SYNTHETIC_U207_DIAGNOSTIC:") {
			t.Fatal("event output bound or sanitization failed; output withheld")
		}
		if eventErrorClass(err) != "failure" || eventErrorDetail(err) != "other" {
			t.Fatal("untyped diagnostic changed classification")
		}
	})
}
