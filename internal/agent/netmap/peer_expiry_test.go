package netmap

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

const (
	soonPeer = "33333333-3333-4333-8333-333333333333"
	longPeer = "44444444-4444-4444-8444-444444444444"
	margin   = int64(NodeKeyExpiryMargin / time.Second)
)

func echoRule(id string) *controlv1.PolicyRule {
	return &controlv1.PolicyRule{PeerNodeId: id, Family: controlv1.AddressFamily_ADDRESS_FAMILY_IPV4, Protocol: controlv1.RuleProtocol_RULE_PROTOCOL_ECHO}
}

// twoPeerSnapshot has one peer whose cutoff is at 1600 and one that outlives the lease.
func twoPeerSnapshot(minor uint32) *controlv1.NetmapEnvelope {
	env := peerViewSnapshot()
	env.ProtocolMinor = minor
	env.LeaseIssuedUnixS, env.LeaseExpiresUnixS = 1500, 5000
	snap := env.GetSnapshot()
	snap.Self.NodeKeyExpiresUnixS = 100000
	snap.InboundGrants = nil
	first := snap.Peers[0]
	first.NodeId, first.MayInitiateEcho, first.NodeKeyExpiresUnixS = soonPeer, false, 1600+margin
	second := proto.Clone(first).(*controlv1.PeerView)
	second.NodeId, second.NodeKeyExpiresUnixS = longPeer, 100000
	second.NodePublicKey = bytes.Repeat([]byte{0x5a}, 32)
	second.DiscoPublicKey = nil
	second.AllowedIps = []string{"100.64.0.77/32", "fd12::77/128"}
	snap.Peers = []*controlv1.PeerView{first, second}
	snap.PolicyFilter = &controlv1.PolicyFilter{
		InboundRules:  []*controlv1.PolicyRule{echoRule(soonPeer), echoRule(longPeer)},
		OutboundRules: []*controlv1.PolicyRule{echoRule(soonPeer), echoRule(longPeer)},
	}
	return env
}

func startTwoPeers(t *testing.T, minor uint32) (*Receiver, *captureCandidateApplier, func(int64)) {
	t.Helper()
	r, a, clock := newCaptureReceiver(t)
	if _, err := r.BuildSubscribeRequest(context.Background(), controlproto.ProtocolVersion{Major: 1, Minor: minor}); err != nil {
		t.Fatal(err)
	}
	if err := r.HandleNetmap(context.Background(), twoPeerSnapshot(minor)); err != nil {
		t.Fatal(err)
	}
	return r, a, clock.Store
}

func peerIDs(peers []AuthorizedPeer) string {
	out := ""
	for _, p := range peers {
		out += p.NodeID[:1]
	}
	return out
}

// ADR-205 point 9: from 1.3 on only the peer whose key ends is taken out.
func TestAB13_PeerExpiryBlastRadius(t *testing.T) {
	ctx := context.Background()
	lead := int64(PeerExpiryLead / time.Second)

	r, a, set := startTwoPeers(t, 3)
	first := a.candidates[0]
	if got := first.MonotonicDeadline.Unix(); got != 1600 {
		t.Fatalf("gate timer ends at %d, want the first cutoff 1600", got)
	}
	if got := first.BaseDeadline.Unix(); got != 5000 {
		t.Fatalf("base deadline %d, want the lease end 5000", got)
	}
	set(1600 - lead - 1)
	if !r.CheckLease(ctx) || len(a.candidates) != 1 || peerIDs(r.AuthorizedPeers()) != "34" {
		t.Fatal("a peer was removed before its time")
	}
	set(1600 - lead)
	if !r.CheckLease(ctx) || len(a.candidates) != 2 {
		t.Fatalf("expired peer not removed: %d views", len(a.candidates))
	}
	second := a.candidates[1]
	if !second.PeerExpiry || second.IsSnapshot || second.Seq != first.Seq || second.AuthDigest != first.AuthDigest || second.EnvelopeDigest != first.EnvelopeDigest {
		t.Fatalf("unexpected view metadata: %+v", second)
	}
	if got := second.MonotonicDeadline.Unix(); got != 5000 {
		t.Fatalf("healthy peer ends at %d, want 5000", got)
	}
	f := second.EffectiveView.GetPolicyFilter()
	if len(second.EffectiveView.GetPeers()) != 1 || len(f.GetInboundRules()) != 1 || len(f.GetOutboundRules()) != 1 || f.GetInboundRules()[0].GetPeerNodeId() != longPeer {
		t.Fatalf("expired peer keeps rules: %+v", second.EffectiveView)
	}
	if peerIDs(r.AuthorizedPeers()) != "4" || r.Status().PeerCount != 1 || len(a.integrity) != 0 {
		t.Fatal("wrong peers after the removal")
	}
	if !r.CheckLease(ctx) || len(a.candidates) != 2 {
		t.Fatal("the removal was repeated")
	}

	// A delta that does not know about the removal must not bring the peer back.
	delta := peerViewSnapshot()
	delta.ProtocolMinor = 3
	delta.Seq, delta.BaseSeq, delta.PolicyRevision = first.Seq+1, first.Seq, first.PolicyRevision+1
	delta.LeaseIssuedUnixS, delta.LeaseExpiresUnixS = 0, 0
	delta.Payload = &controlv1.NetmapEnvelope_Delta{Delta: &controlv1.NetmapDelta{}}
	set(1500) // A clock that goes back does not renew the key either.
	if err := r.HandleNetmap(ctx, delta); err != nil {
		t.Fatal(err)
	}
	set(1700)
	if !r.CheckLease(ctx) || peerIDs(r.AuthorizedPeers()) != "4" {
		t.Fatalf("peers %q after a delta", peerIDs(r.AuthorizedPeers()))
	}
	set(5000)
	if r.CheckLease(ctx) || r.AuthorizedPeers() != nil {
		t.Fatal("the lease did not end")
	}

	// Older versions end the whole view at the first cutoff.
	r, a, set = startTwoPeers(t, 2)
	if !a.candidates[0].BaseDeadline.IsZero() || a.candidates[0].MonotonicDeadline.Unix() != 1600 {
		t.Fatal("1.2 view has a separate base deadline")
	}
	set(1600)
	if r.CheckLease(ctx) || len(a.candidates) != 1 || !errors.Is(a.integrity[0], ErrLeaseExpired) {
		t.Fatal("1.2 agent did not close at the first expiry")
	}
}

// AB-13: when the view without the expired peer cannot be installed, all of it ends.
func TestAB13_PeerExpiryFailureEndsTheView(t *testing.T) {
	r, a, set := startTwoPeers(t, 3)
	failing := &failingApplier{captureCandidateApplier: a}
	r.applier = failing
	set(1598)
	if r.CheckLease(context.Background()) || r.AuthorizedPeers() != nil || !r.Status().LeaseExpired || len(a.integrity) != 1 {
		t.Fatal("a failed removal left the view in use")
	}
}

type failingApplier struct{ *captureCandidateApplier }

func (*failingApplier) ApplyView(context.Context, CandidateView) error { return errors.New("injected") }
