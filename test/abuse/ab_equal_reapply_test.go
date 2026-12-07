package abuse

import (
	"context"
	"net/netip"
	"testing"

	"github.com/zed378/zedhub/internal/agent/admission"
)

// AB-10/AB-11: controller epoch changes retain only still-valid echo state;
// changing authorization must clear it before the gate reopens (ADR-029/055).
func TestAB10_AB11_EqualSnapshotReapply(t *testing.T) {
	f := &removalFilter{}
	i := newABRuntimeInstaller(t, f, &abRuntimeDataplane{}, &abRuntimeStore{}, newABRuntimeClock(1000))
	ctx := context.Background()
	if err := i.Start(ctx, abRuntimeMachinePub()); err != nil {
		t.Fatal(err)
	}
	v := admission.View{NetworkID: abRuntimeNetUUID, RecipientNodeID: abRuntimeNodeUUID,
		HistoryEpoch: 1, Seq: 1, PolicyRevision: 1, IsSnapshot: true, LeaseIssuedUnixS: 1000, LeaseExpiresUnixS: 4600,
		AuthDigest: [32]byte{1}, EnvelopeDigest: [32]byte{2},
		Self: admission.SelfConfig{NetworkID: abRuntimeNetUUID, NodeID: abRuntimeNodeUUID, NodePublicKey: abRuntimeNodePub(),
			LifecycleState: admission.LifecycleActive, NodeKeyExpiresUnixS: 10000, Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")}},
		Peers: []admission.PeerConfig{{NodeID: abRuntimePeerUUID, NodePublicKey: abRuntimePeerPub(), LifecycleState: admission.LifecycleActive,
			NodeKeyExpiresUnixS: 10000, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")}, MayInitiateEcho: true}},
	}
	if err := i.Apply(ctx, v, abRuntimeMachinePub()); err != nil {
		t.Fatal(err)
	}
	f.live = true
	v.HistoryEpoch = 2
	v.EnvelopeDigest = [32]byte{3}
	if err := i.Apply(ctx, v, abRuntimeMachinePub()); err != nil {
		t.Fatal(err)
	}
	if !f.live || !i.Status().GateOpen || i.Status().ActiveEpoch != 2 {
		t.Fatal("equal epoch reset cleared live state or failed to commit")
	}
	v.HistoryEpoch = 3
	v.PolicyRevision = 2
	v.AuthDigest = [32]byte{4}
	v.EnvelopeDigest = [32]byte{5}
	v.Peers = nil
	if err := i.Apply(ctx, v, abRuntimeMachinePub()); err != nil {
		t.Fatal(err)
	}
	if f.live || !i.Status().GateOpen {
		t.Fatal("changed authorization retained live state")
	}
}
