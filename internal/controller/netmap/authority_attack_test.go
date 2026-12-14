package netmap

import (
	"math"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestAB03_AB11_AB12_SameRevisionCannotRewritePeerAuthority(t *testing.T) {
	network := fixtureID(t, "11111111-1111-4111-8111-111111111111")
	node := fixtureID(t, "22222222-2222-4222-8222-222222222222")
	peerID := fixtureID(t, "33333333-3333-4333-8333-333333333333")
	grantID := fixtureID(t, "44444444-4444-4444-8444-444444444444")
	otherGrantID := fixtureID(t, "55555555-5555-4555-8555-555555555555")
	for _, tc := range []struct {
		name   string
		mutate func(*store.PeerSnapshot)
	}{
		{"public_key", func(p *store.PeerSnapshot) { p.ActiveKey.NodePubKey[0] ^= 0xff }},
		{"ipv4_owner", func(p *store.PeerSnapshot) { p.Allocation.IPv4[3] = 3 }},
		{"ipv6_owner", func(p *store.PeerSnapshot) { p.Allocation.IPv6[15] = 3 }},
		{"key_lifetime", func(p *store.PeerSnapshot) { p.ActiveKey.ExpiresAt++ }},
		{"initiation_permission", func(p *store.PeerSnapshot) { p.MayInitiateEcho = false }},
		{"inbound_permission", func(p *store.PeerSnapshot) { p.InboundGrantID = nil }},
		{"grant_identity", func(p *store.PeerSnapshot) { p.InboundGrantID = &otherGrantID }},
		{"membership", func(p *store.PeerSnapshot) { p.Node.State = store.NodeStateDisabled }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer := makeHubTestRecord(network, peerID, 2, store.NodeStateActive, 200000, "198.51.100.2:51820")
			input := &store.NetmapSnapshotInput{
				Recipient: makeHubTestRecord(network, node, 1, store.NodeStateActive, 200000, ""),
				Peers: []store.PeerSnapshot{{
					Node: peer.Node, ActiveKey: peer.ActiveKey, Allocation: peer.Allocation,
					MayInitiateEcho: true, InboundGrantID: &grantID,
				}},
				PolicyRevision: 3,
			}
			view, err := compileSnapshotView(input, 1000)
			if err != nil {
				t.Fatal(err)
			}
			before := proto.Clone(view)
			h, err := NewHub(HubConfig{
				Repo: &staticSnapshotRepo{snap: input}, HistoryEpoch: 7,
				Now: func() time.Time { return time.Unix(1000, 0) },
			})
			if err != nil {
				t.Fatal(err)
			}
			sub := &subscriberState{
				networkID: network, nodeID: node, seq: 1, policyRevision: 3,
				highWaterCommitPos: 1, lastView: view, initialized: true,
			}
			// ADR-051/088, AB-03/11/12: a repository rewrite cannot hide an
			// ownership or grant change behind the already delivered revision.
			tc.mutate(&input.Peers[0])
			err = h.applyEventToSubscriberLocked(t.Context(), sub, store.OutboxEvent{CommitPos: 2, NetworkID: network})
			if status.Code(err) != codes.Aborted {
				t.Fatalf("same-revision rewrite = %v, want Aborted", err)
			}
			if sub.seq != 1 || sub.policyRevision != 3 || !proto.Equal(sub.lastView, before) {
				t.Fatal("rejected rewrite changed delivered authority")
			}
		})
	}
}

func TestAB12_AB13_ReplayCountersCannotRestoreRecipientMembership(t *testing.T) {
	network := fixtureID(t, "11111111-1111-4111-8111-111111111111")
	node := fixtureID(t, "22222222-2222-4222-8222-222222222222")
	for _, tc := range []struct {
		name   string
		state  store.NodeState
		expiry int64
	}{
		{"disabled", store.NodeStateDisabled, 200000},
		{"removed", store.NodeStateRemoved, 200000},
		{"expired_state", store.NodeStateExpired, 200000},
		{"expired_key", store.NodeStateActive, 1000},
		{"expiry_margin", store.NodeStateActive, 1300},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := &store.NetmapSnapshotInput{
				Recipient:      makeHubTestRecord(network, node, 1, tc.state, tc.expiry, ""),
				PolicyRevision: 3,
			}
			h, err := NewHub(HubConfig{
				Repo: &staticSnapshotRepo{snap: input}, HistoryEpoch: 7,
				Now: func() time.Time { return time.Unix(1000, 0) },
			})
			if err != nil {
				t.Fatal(err)
			}
			// ADR-030/067, AB-12/13: attacker-supplied resume counters are
			// diagnostic only, even with a previously authenticated identity.
			err = h.StreamNetmap(t.Context(),
				&transport.AuthenticatedSession{
					NetworkID: network.String(), NodeID: node.String(),
					SelectedVersion: controlproto.ProtocolVersion{
						Major: controlproto.SupportedProtocolMajor,
						Minor: controlproto.SupportedProtocolMinor,
					},
				},
				&controlv1.SubscribeNetmapRequest{
					ProtocolMajor:    controlproto.SupportedProtocolMajor,
					ProtocolMinor:    controlproto.SupportedProtocolMinor,
					LastHistoryEpoch: math.MaxUint64, LastSeq: math.MaxUint64,
				}, &transport.SubscriberSender{})
			if status.Code(err) != codes.PermissionDenied {
				t.Fatalf("replayed subscription = %v, want PermissionDenied", err)
			}
			if len(h.subs) != 0 {
				t.Fatal("rejected recipient retained a subscription")
			}
		})
	}
}
