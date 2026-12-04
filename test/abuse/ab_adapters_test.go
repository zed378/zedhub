package abuse

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/adapters"
	"github.com/zed378/zedhub/internal/agent/install"
	"github.com/zed378/zedhub/internal/agent/netmap"
	"github.com/zed378/zedhub/internal/agent/ping"
	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
)

type adapterRuntime struct{}

func (adapterRuntime) Snapshot() agentruntime.RuntimeStatus {
	return agentruntime.RuntimeStatus{Running: true}
}

func TestAB12_AB13_AdaptersRevokeInstalledProbeAuthority(t *testing.T) {
	process, stop := context.WithCancel(t.Context())
	defer stop()
	views, err := adapters.NewViews(process)
	if err != nil {
		t.Fatal(err)
	}
	a, err := adapters.New(adapters.Config{NodeID: "11111111-1111-4111-8111-111111111111", NetworkID: "22222222-2222-4222-8222-222222222222", Runtime: adapterRuntime{}, Installed: views})
	if err != nil {
		t.Fatal(err)
	}
	v := adapters.InstalledView{Deadline: time.Now().Add(time.Minute), Installation: install.Status{Started: true, GateOpen: true, HasActiveSessionSnapshot: true, ActiveEpoch: 1, ActiveSeq: 1, ActivePolicyRevision: 1, LeaseExpiresUnixS: 2000000000}, Netmap: netmap.StatusSnapshot{HasInstalled: true, HistoryEpoch: 1, Seq: 1, PolicyRevision: 1, LeaseExpiresUnixS: 2000000000}, Peers: []netmap.AuthorizedPeer{{NodeID: "33333333-3333-4333-8333-333333333333", NodePublicKey: [32]byte{1}, Addresses: []netip.Addr{netip.MustParseAddr("100.64.0.2")}, MayInitiateEcho: true, LeaseExpiresUnixS: 2000000000}}}
	for _, event := range []string{"revocation", "down", "detach", "process-stop"} {
		if err := views.Publish(v); err != nil {
			t.Fatal(err)
		}
		probe, err := a.ProbeContext(t.Context(), netip.MustParseAddr("100.64.0.2"))
		if err != nil {
			t.Fatal(err)
		}
		switch event {
		case "revocation":
			revoked := v
			revoked.Peers = nil
			if err := views.Publish(revoked); err != nil {
				t.Fatal(err)
			}
		case "down":
			views.CancelProbes()
		case "detach":
			views.Detach()
		case "process-stop":
			stop()
		}
		select {
		case <-probe.Done():
		case <-time.After(time.Second):
			t.Fatalf("%s retained probe", event)
		}
		if _, err := a.ProbeContext(t.Context(), netip.MustParseAddr("100.64.0.2")); !errors.Is(err, ping.ErrProbeUnauthorized) {
			t.Fatalf("%s granted stale probe: %v", event, err)
		}
		if _, ok, err := a.ResolvePeer(t.Context(), "192.0.2.1"); ok || err != nil {
			t.Fatalf("unrelated peer disclosed: %v, %v", ok, err)
		}
	}
}
