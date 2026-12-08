package filter

import (
	"context"
	"errors"
	"testing"
	"time"
)

// ADR-055 / AB-10: output overflow after the open transaction commits must
// trigger closure just like a failed post-open readback, never leave access open.
func TestAB10_OpenGateClosesAfterAcknowledgementOverflow(t *testing.T) {
	for _, mode := range []string{"open-stdout-overflow", "open-stderr-overflow"} {
		t.Run(mode, func(t *testing.T) {
			m, dir := testNFTManager(t, "closed")
			ctx := context.Background()
			// The helper must write MaxNFTReadbackBytes+1 bytes; the race detector makes that
			// slower than the 3 s fixture timeout, which would turn it into an unknown outcome.
			m.timeout = 30 * time.Second
			if err := m.EnsureClosedTable(ctx, true); err != nil {
				t.Fatal(err)
			}
			helperMode(t, dir, mode)
			if err := m.OpenGate(ctx, 30*time.Second); !errors.Is(err, ErrReadbackMismatch) {
				t.Fatal("gate-open output overflow did not return the bounded-output error")
			}
			snap, exists, err := m.readbackLocked(ctx)
			if err != nil || !exists {
				t.Fatal("could not inspect the owned table after gate-open failure")
			}
			if len(snap.GateOpen) != 0 {
				t.Fatal("failed gate-open acknowledgement left traffic enabled")
			}
		})
	}
}
