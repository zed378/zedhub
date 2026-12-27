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
	v := adapters.InstalledView{Deadline: time.Now().Add(time.Minute), Installation: install.Status{Started: true, GateOpen: true, HasActiveSessionSnapshot: true, ActiveEpoch: 1, ActiveSeq: 1, ActivePolicyRevision: 1, LeaseExpiresUnixS: 2000000000}, Netmap: netmap.StatusSnapshot{HasInstalled: true, HistoryEpoch: 1, Seq: 1, PolicyRevision: 1, LeaseExpiresUnixS: 2000000000}, Peers: []netmap.AuthorizedPeer{{NodeID: "33333333-3333-4333-8333-333333333333", NodePublicKey: [32]byte{1}, Addresses: []netip.Addr{netip.MustParseAddr("100.64.0.2")}, EchoAddresses: []netip.Addr{netip.MustParseAddr("100.64.0.2")}, MayInitiateEcho: true, LeaseExpiresUnixS: 2000000000}}}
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

func TestAB12_AdaptersDenyNameAndUngrantedInitiation(t *testing.T) {
	views, err := adapters.NewViews(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	a, err := adapters.New(adapters.Config{
		NodeID:    "11111111-1111-4111-8111-111111111111",
		NetworkID: "22222222-2222-4222-8222-222222222222",
		Runtime:   adapterRuntime{},
		Installed: views,
	})
	if err != nil {
		t.Fatal(err)
	}
	v := adapters.InstalledView{
		Deadline:     time.Now().Add(time.Minute),
		Installation: install.Status{Started: true, GateOpen: true, HasActiveSessionSnapshot: true, ActiveEpoch: 1, ActiveSeq: 1, ActivePolicyRevision: 1, LeaseExpiresUnixS: 2000000000},
		Netmap:       netmap.StatusSnapshot{HasInstalled: true, HistoryEpoch: 1, Seq: 1, PolicyRevision: 1, LeaseExpiresUnixS: 2000000000},
		Peers:        []netmap.AuthorizedPeer{{NodeID: "33333333-3333-4333-8333-333333333333", NodePublicKey: [32]byte{1}, Addresses: []netip.Addr{netip.MustParseAddr("100.64.0.2")}, MayInitiateEcho: false, LeaseExpiresUnixS: 2000000000}},
	}
	if err := views.Publish(v); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := a.ResolvePeer(t.Context(), "peer-name"); ok || err != nil {
		t.Fatalf("PG-39 peer name disclosed: %v, %v", ok, err)
	}
	peer, ok, err := a.ResolvePeer(t.Context(), "100.64.0.2")
	if err != nil || !ok || len(peer.EchoAddresses) != 0 {
		t.Fatalf("unexpected echo initiation flag: %+v, %v, %v", peer, ok, err)
	}
	if _, err := a.ProbeContext(t.Context(), netip.MustParseAddr("100.64.0.2")); !errors.Is(err, ping.ErrProbeUnauthorized) {
		t.Fatalf("ungranted outbound echo authorized: %v", err)
	}
}

func TestAB13_AdaptersEndOnLeaseAndKeyCutoff(t *testing.T) {
	views, err := adapters.NewViews(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	a, err := adapters.New(adapters.Config{
		NodeID:    "11111111-1111-4111-8111-111111111111",
		NetworkID: "22222222-2222-4222-8222-222222222222",
		Runtime:   adapterRuntime{},
		Installed: views,
	})
	if err != nil {
		t.Fatal(err)
	}
	v := adapters.InstalledView{
		Deadline:     time.Now().Add(200 * time.Millisecond),
		Installation: install.Status{Started: true, GateOpen: true, HasActiveSessionSnapshot: true, ActiveEpoch: 1, ActiveSeq: 1, ActivePolicyRevision: 1, LeaseExpiresUnixS: 2000000000},
		Netmap:       netmap.StatusSnapshot{HasInstalled: true, HistoryEpoch: 1, Seq: 1, PolicyRevision: 1, LeaseExpiresUnixS: 2000000000},
		Peers:        []netmap.AuthorizedPeer{{NodeID: "33333333-3333-4333-8333-333333333333", NodePublicKey: [32]byte{1}, Addresses: []netip.Addr{netip.MustParseAddr("100.64.0.2")}, EchoAddresses: []netip.Addr{netip.MustParseAddr("100.64.0.2")}, MayInitiateEcho: true, LeaseExpiresUnixS: 2000000000}},
	}
	if err := views.Publish(v); err != nil {
		t.Fatal(err)
	}
	probe, err := a.ProbeContext(t.Context(), netip.MustParseAddr("100.64.0.2"))
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-probe.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("probe outlived monotonic lease/key cutoff")
	}
	st, err := a.Status(t.Context())
	if err != nil || st.GateOpen || len(st.Peers) != 0 {
		t.Fatalf("expired cutoff disclosed active view: %+v, %v", st, err)
	}
	if _, ok, err := a.ResolvePeer(t.Context(), "100.64.0.2"); ok || err != nil {
		t.Fatalf("expired cutoff resolved peer: %v, %v", ok, err)
	}
	if _, err := a.ProbeContext(t.Context(), netip.MustParseAddr("100.64.0.2")); !errors.Is(err, ping.ErrProbeUnauthorized) {
		t.Fatalf("expired cutoff granted probe: %v", err)
	}
}
