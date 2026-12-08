package lifecycle

import (
	"context"
	"testing"

	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
)

type abandonStatusRuntime struct {
	fakeRuntime
	active bool
}

func (r *abandonStatusRuntime) Snapshot() agentruntime.RuntimeStatus {
	// The test uses the active operation rather than its enrollment details.
	return agentruntime.RuntimeStatus{Abandoning: r.active}
}

// ADR-143/099: socket status adds the optional field, then drops it when the
// operation finishes. No stale gate/peer authority can accompany abandonment.
func TestStatusAbandoningRound53(t *testing.T) {
	r := &abandonStatusRuntime{active: true}
	h, err := New(Dependencies{Runtime: r, Status: fakeStatus{value: Status{State: "down"}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, active := range []bool{true, false} {
		r.active = active
		resp, err := h.Handle(context.Background(), request("status", struct{}{}))
		if err != nil || !resp.OK {
			t.Fatalf("status error: %v, response=%+v", err, resp)
		}
		got := payload(t, resp)
		if active {
			if got["state"] != "abandoning" || got["abandoning"] != true || got["gateOpen"] != false {
				t.Fatalf("abandon status=%v", got)
			}
		} else {
			if got["state"] != "down" {
				t.Fatalf("completed state=%v", got)
			}
			if _, exists := got["abandoning"]; exists {
				t.Fatalf("optional field retained: %v", got)
			}
		}
	}
}
