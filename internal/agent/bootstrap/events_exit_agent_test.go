//go:build linux || windows || darwin

package bootstrap

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"

	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
)

// AB-21: adding dependency text/fields, accepting an error-text impersonation,
// or misclassifying a wrapped sentinel must fail at the actual logging sink.
func TestAB21_RuntimeExitFixedFieldsAndWrappedCanary(t *testing.T) {
	const canary = "SYNTHETIC_U222_SECRET\nforged=true 192.0.2.222"
	for _, tc := range []struct {
		name, detail string
		err          error
	}{
		{"control", "control_session_stopped", agentruntime.ErrControlSessionStopped},
		{"lease", "lease_check", agentruntime.ErrLeaseCheck},
		{"shutdown", "shutdown_failed", agentruntime.ErrShutdown},
		{"other", "other", errors.New("unknown")},
		{"text_imitation", "other", errors.New("control_session_stopped lease_check shutdown_failed")},
		{"joined", "control_session_stopped", errors.Join(agentruntime.ErrControlSessionStopped, agentruntime.ErrShutdown)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			e := NewEventLogger(&out)
			e.RuntimeExit(fmt.Errorf("%s: %w", canary, tc.err))
			if strings.Contains(out.String(), canary) || strings.Contains(out.String(), "SYNTHETIC") || strings.Contains(out.String(), "forged") {
				t.Fatal("runtime exit leaked error text; output withheld")
			}
			// Permit only slog's timestamp and the standard fixed envelope;
			// the entire payload is anchored so extra attributes fail AB-21.
			want := `^time=\S+ level=ERROR msg="agent event" component=zedhubd event=runtime_exit outcome=failure reason=runtime detail=` + tc.detail + "\n$"
			if !regexp.MustCompile(want).MatchString(out.String()) {
				t.Fatal("runtime exit fields differ from fixed allowlist; output withheld")
			}
		})
	}
}

func TestAB21_RuntimeExitNilDoesNotLog(t *testing.T) {
	var out bytes.Buffer
	NewEventLogger(&out).RuntimeExit(nil)
	if out.Len() != 0 {
		t.Fatal("nil runtime exit emitted a failure")
	}
	var disabled *EventLogger
	disabled.RuntimeExit(agentruntime.ErrLeaseCheck)
}
