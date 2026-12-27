package netmap

import (
	"bytes"
	"context"
	"slices"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controlproto"
	"google.golang.org/protobuf/proto"
)

func TestAB12_AB13_PeerWithdrawalRemovesAuthorityAndMetadata(t *testing.T) {
	network := fixtureID(t, "11111111-1111-4111-8111-111111111111")
	selfID := fixtureID(t, "22222222-2222-4222-8222-222222222222")
	peerID := fixtureID(t, "33333333-3333-4333-8333-333333333333")
	grantID := fixtureID(t, "44444444-4444-4444-8444-444444444444")
	self := makeHubTestRecord(network, selfID, 1, store.NodeStateActive, 200000, "")
	peer := makeHubTestRecord(network, peerID, 2, store.NodeStateActive, 200000, "198.51.100.2:51820")
	// AB-12/AB-13: withdrawal must remove both directions and all metadata,
	// even when the repository still supplies a formerly authorized peer.
	peer.ActiveKey.NodePubKey = [32]byte{0x71, 0x82, 0x93, 0xa4, 0xb5, 0xc6, 0xd7, 0xe8}
	basePeer := store.PeerSnapshot{Node: peer.Node, ActiveKey: peer.ActiveKey, Allocation: peer.Allocation, MayInitiateEcho: true, InboundGrantID: &grantID}
	before, err := compileSnapshotView(&store.NetmapSnapshotInput{Recipient: self, Peers: []store.PeerSnapshot{basePeer}}, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(before.Peers) != 1 || len(before.InboundGrants) != 1 || !before.Peers[0].MayInitiateEcho {
		t.Fatal("authorized control did not contain both permissions")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*store.PeerSnapshot)
	}{
		{"grant_removed", func(p *store.PeerSnapshot) { p.MayInitiateEcho, p.InboundGrantID = false, nil }},
		{"disabled", func(p *store.PeerSnapshot) { p.Node.State = store.NodeStateDisabled }},
		{"removed", func(p *store.PeerSnapshot) { p.Node.State = store.NodeStateRemoved }},
		{"expired_state", func(p *store.PeerSnapshot) { p.Node.State = store.NodeStateExpired }},
		{"key_at_expiry", func(p *store.PeerSnapshot) { p.ActiveKey.ExpiresAt = 1000 }},
		{"key_past_expiry", func(p *store.PeerSnapshot) { p.ActiveKey.ExpiresAt = 999 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := basePeer
			tc.mutate(&p)
			input := &store.NetmapSnapshotInput{Recipient: self, Peers: []store.PeerSnapshot{p}}
			after, err := compileSnapshotView(input, 1000)
			if err != nil {
				t.Fatal(err)
			}
			if len(after.Peers) != 0 || len(after.InboundGrants) != 0 {
				t.Fatal("withdrawn peer or inbound authority survived")
			}
			if err := controlproto.ValidateStrictP1Snapshot(after, network.String(), selfID.String()); err != nil {
				t.Fatal(err)
			}
			raw, err := proto.Marshal(after)
			if err != nil {
				t.Fatal(err)
			}
			for _, marker := range [][]byte{[]byte(peerID.String()), peer.ActiveKey.NodePubKey[:], []byte(peer.Node.Endpoint), []byte(grantID.String())} {
				if bytes.Contains(raw, marker) {
					t.Fatal("withdrawn metadata disclosed by snapshot")
				}
			}
			delta := compileDelta(before, after)
			if delta == nil || !slices.Equal(delta.RemovePeerIds, []string{peerID.String()}) || len(delta.UpsertPeers) != 0 {
				t.Fatal("withdrawal did not emit exactly the peer removal")
			}
			if delta.FilterUpdate == nil || !delta.FilterUpdate.ReplaceAll || len(delta.FilterUpdate.Grants) != 0 {
				t.Fatal("withdrawal retained an inbound grant")
			}
			resync, err := compileSnapshotView(input, 1000)
			if err != nil || !proto.Equal(after, resync) {
				t.Fatal("fresh snapshot restored withdrawn authority")
			}
		})
	}
}

func TestAB15_ForeignOutboxRevocationCannotCancelSubscriber(t *testing.T) {
	network := fixtureID(t, "11111111-1111-4111-8111-111111111111")
	foreign := fixtureID(t, "99999999-9999-4999-8999-999999999999")
	node := fixtureID(t, "22222222-2222-4222-8222-222222222222")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	sub := &subscriberState{networkID: network, nodeID: node, initialized: true, highWaterCommitPos: 1, cancel: cancel}
	h := &Hub{subs: map[store.ID]*subscriberState{node: sub}}
	// AB-15: matching a node ID cannot bypass the event's network scope.
	ev := store.OutboxEvent{CommitPos: 2, NetworkID: foreign, ScopeNodeID: &node, ChangeKind: "node.state.disabled"}
	h.dispatchEvents(t.Context(), []store.OutboxEvent{ev})
	if ctx.Err() != nil || sub.highWaterCommitPos != 1 {
		t.Fatal("foreign network event affected subscriber")
	}
	ev.NetworkID = network
	h.dispatchEvents(t.Context(), []store.OutboxEvent{ev})
	if ctx.Err() != context.Canceled || sub.highWaterCommitPos != 2 {
		t.Fatal("same-network revocation control did not cancel subscriber")
	}
}
