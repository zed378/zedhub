package lifecycle

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/zed378/zedhub/internal/agent/localapi"
)

type r59StatusFunc func(context.Context) (Status, error)

func (f r59StatusFunc) Status(ctx context.Context) (Status, error) { return f(ctx) }

// ADR-110: the installer can confirm the gate before publishing its status view.
func TestR59UpWaitsForPublishedActivation(t *testing.T) {
	for _, state := range []string{"connected", "offline-lease"} {
		t.Run(state, func(t *testing.T) {
			observed := make(chan struct{})
			published := make(chan struct{})
			calls := 0
			h, err := New(Dependencies{Runtime: &fakeRuntime{}, Status: r59StatusFunc(func(ctx context.Context) (Status, error) {
				calls++
				if calls == 1 {
					close(observed)
					select {
					case <-published:
						return Status{State: "connecting"}, nil
					case <-ctx.Done():
						return Status{}, ctx.Err()
					}
				}
				return Status{State: state, GateOpen: true, NodeID: "node", NetworkID: "network", Addresses: []string{"100.64.0.1/32"}}, nil
			})})
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan localapi.Response, 1)
			go func() {
				resp, _ := h.Handle(t.Context(), request("up", localapi.UpRequest{}))
				done <- resp
			}()
			<-observed
			close(published)
			resp := <-done
			var result upResult
			if err := json.Unmarshal(resp.Payload, &result); err != nil {
				t.Fatal(err)
			}
			if !resp.OK || result.State != state || result.NodeID != "node" || result.NetworkID != "network" || len(result.Addresses) != 1 || result.Addresses[0] != "100.64.0.1/32" {
				t.Fatalf("up returned before published activation: response=%+v result=%+v", resp, result)
			}
		})
	}
}
