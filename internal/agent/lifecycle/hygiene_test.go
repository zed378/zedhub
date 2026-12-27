package lifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/localapi"
)

// AB-21: a dependency can include credentials or hostile peer text in its
// failure; every local operation must replace that text before serialization.
func TestAB21_LocalDependencyFailuresDoNotEchoCanaries(t *testing.T) {
	const canary = "synthetic-u326-private-token-cookie"
	for _, stage := range []string{"up", "down", "status", "up-status", "ping-status", "peer", "probe", "unknown-code", "raw-peer"} {
		t.Run(stage, func(t *testing.T) {
			dependencyErr := errors.New(canary + " https://" + canary + ".invalid\nraw-peer-input")
			runtime := &fakeRuntime{}
			status := fakeStatus{value: Status{State: "up", GateOpen: true}}
			peers := fakePeers{found: true, peer: Peer{Active: true, Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.9")}, EchoAddresses: []netip.Addr{netip.MustParseAddr("192.0.2.9")}}}
			pinger := &fakePinger{}
			req := request("ping", map[string]any{"target": "peer", "count": 1})
			switch stage {
			case "up", "unknown-code":
				runtime.err = dependencyErr
				if stage == "unknown-code" {
					runtime.err = abandonError(canary)
				}
				req = request("up", localapi.UpRequest{PreauthKey: canary})
			case "down":
				runtime.err = dependencyErr
				req = request("down", struct{}{})
			case "status":
				status.err = dependencyErr
				req = request("status", struct{}{})
			case "up-status":
				status.err = dependencyErr
				req = request("up", localapi.UpRequest{PreauthKey: canary})
			case "ping-status":
				status.err = dependencyErr
			case "peer", "raw-peer":
				peers.err = dependencyErr
				if stage == "raw-peer" {
					req = request("ping", map[string]any{"target": canary + "\nraw-peer-input"})
				}
			case "probe":
				pinger.err = dependencyErr
			}
			h, err := New(Dependencies{Runtime: runtime, Status: status, Peers: peers, Pinger: pinger})
			if err != nil {
				t.Fatal("handler construction failed")
			}
			resp, err := h.Handle(context.Background(), req)
			if err != nil || resp.OK || resp.Error == nil || resp.Error.Code != "INTERNAL" {
				t.Fatal("dependency failure did not produce the safe failure category")
			}
			encoded, err := json.Marshal(resp)
			if err != nil {
				t.Fatal("response encoding failed")
			}
			for _, forbidden := range []string{canary, "SYNTHETIC_SECRET_abandon", "raw-peer-input"} {
				if strings.Contains(string(encoded), forbidden) {
					t.Fatal("response disclosed dependency or request text")
				}
			}
		})
	}
}
