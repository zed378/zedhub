package netmap

import (
	"context"
	"testing"

	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/netmapdigest"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

// A filter on protocol 1.2 replaces the last one as a whole, stays when a delta
// does not name it, and never disagrees with the peers of the view (ADR-202).
func TestAB10_ReceiverPolicyFilter(t *testing.T) {
	ctx := context.Background()
	const peer = "33333333-3333-4333-8333-333333333333"
	filter := func(id string, port uint32) *controlv1.PolicyFilter {
		return &controlv1.PolicyFilter{InboundRules: []*controlv1.PolicyRule{{PeerNodeId: id,
			Family: controlv1.AddressFamily_ADDRESS_FAMILY_IPV4, Protocol: controlv1.RuleProtocol_RULE_PROTOCOL_TCP,
			DestinationPorts: []*controlv1.PortRange{{FromPort: port, ToPort: port}}}}}
	}
	delta := func(seq uint64, d *controlv1.NetmapDelta) *controlv1.NetmapEnvelope {
		env := peerViewSnapshot()
		env.ProtocolMinor = 2
		env.Seq, env.BaseSeq, env.PolicyRevision = seq, seq-1, seq
		env.LeaseIssuedUnixS, env.LeaseExpiresUnixS = 0, 0
		env.Payload = &controlv1.NetmapEnvelope_Delta{Delta: d}
		return env
	}
	start := func(t *testing.T) (*Receiver, *captureCandidateApplier) {
		t.Helper()
		r, a, _ := newCaptureReceiver(t)
		if _, err := r.BuildSubscribeRequest(ctx, controlproto.ProtocolVersion{Major: 1, Minor: 2}); err != nil {
			t.Fatal(err)
		}
		env := peerViewSnapshot()
		env.ProtocolMinor = 2
		env.GetSnapshot().Peers[0].MayInitiateEcho = false
		env.GetSnapshot().PolicyFilter = filter(peer, 22)
		if err := r.HandleNetmap(ctx, env); err != nil {
			t.Fatal(err)
		}
		return r, a
	}

	r, a := start(t)
	for i, step := range []struct {
		delta *controlv1.NetmapDelta
		want  *controlv1.PolicyFilter
	}{
		{&controlv1.NetmapDelta{}, filter(peer, 22)},
		{&controlv1.NetmapDelta{PolicyFilterUpdate: filter(peer, 443)}, filter(peer, 443)},
		{&controlv1.NetmapDelta{RemovePeerIds: []string{peer}, PolicyFilterUpdate: &controlv1.PolicyFilter{}}, &controlv1.PolicyFilter{}},
	} {
		before := a.candidates[len(a.candidates)-1].AuthDigest
		if err := r.HandleNetmap(ctx, delta(uint64(i+2), step.delta)); err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		c := a.candidates[len(a.candidates)-1]
		if !proto.Equal(c.EffectiveView.GetPolicyFilter(), step.want) || c.EffectiveView.GetPolicyFilter() == nil {
			t.Errorf("step %d: filter %+v, want %+v", i, c.EffectiveView.GetPolicyFilter(), step.want)
		}
		if want, err := netmapdigest.AuthorizationDigestForVersion(c.EffectiveView, 2); err != nil || c.AuthDigest != want {
			t.Errorf("step %d: digest %v", i, err)
		}
		if (i == 0) != (c.AuthDigest == before) {
			t.Errorf("step %d: a changed filter must change the digest, and only that", i)
		}
	}

	for name, d := range map[string]*controlv1.NetmapDelta{
		"rules for an unknown peer":    {PolicyFilterUpdate: filter("44444444-4444-4444-8444-444444444444", 22)},
		"a peer that loses its rules":  {PolicyFilterUpdate: &controlv1.PolicyFilter{}},
		"rules of a peer that left":    {RemovePeerIds: []string{peer}},
		"a rule with a port that is 0": {PolicyFilterUpdate: filter(peer, 0)},
	} {
		r, a := start(t)
		if err := r.HandleNetmap(ctx, delta(2, d)); err == nil || len(a.candidates) != 1 {
			t.Errorf("%s: error %v, %d views applied", name, err, len(a.candidates))
		}
	}
}
