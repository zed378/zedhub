package netmap

import (
	"context"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

type revokeCall struct {
	node   string
	stream uint64
}

type revokeRecorder struct {
	nodeCalls   []string
	streamCalls []revokeCall
}

func (r *revokeRecorder) RevokeNodeStream(node string) bool {
	r.nodeCalls = append(r.nodeCalls, node)
	return true
}

func (r *revokeRecorder) RevokeStream(node string, stream uint64) bool {
	r.streamCalls = append(r.streamCalls, revokeCall{node, stream})
	return true
}

type revokeSnapshotRepo struct {
	store.Repository
	onRead func()
}

func (r *revokeSnapshotRepo) ReadNetworkSnapshotForNode(context.Context, store.ID, store.ID) (*store.NetmapSnapshotInput, error) {
	r.onRead()
	return nil, store.ErrNotFound
}

func TestAB13_SubscriberRevocationUsesAuthenticatedStream(t *testing.T) {
	for _, replaced := range []bool{false, true} {
		name := "current"
		if replaced {
			name = "replaced"
		}
		t.Run(name, func(t *testing.T) {
			network := fixtureID(t, "11111111-1111-4111-8111-111111111111")
			node := fixtureID(t, "22222222-2222-4222-8222-222222222222")
			registry := &revokeRecorder{}
			repo := &revokeSnapshotRepo{}
			h := &Hub{repo: repo, registry: registry, historyEpoch: 1 << 32, subs: make(map[store.ID]*subscriberState)}
			replacementCtx, cancel := context.WithCancel(t.Context())
			defer cancel()
			repo.onRead = func() {
				old := h.subs[node]
				if replaced {
					h.subs[node] = &subscriberState{nodeID: node, networkID: network, cancel: cancel}
				}
				// ADR-144 / AB-13: stale work may not cancel a newer RPC,
				// including when the registry has advanced before hub cleanup.
				h.revokeSubscriber(old)
			}
			err := h.StreamNetmap(t.Context(), &transport.AuthenticatedSession{
				NetworkID: network.String(), NodeID: node.String(), StreamID: 41,
				SelectedVersion: controlproto.ProtocolVersion{
					Major: controlproto.SupportedProtocolMajor,
					Minor: controlproto.SupportedProtocolMinor,
				},
			}, &controlv1.SubscribeNetmapRequest{
				ProtocolMajor: controlproto.SupportedProtocolMajor,
				ProtocolMinor: controlproto.SupportedProtocolMinor,
			}, &transport.SubscriberSender{})
			if err == nil {
				t.Fatal("missing recipient accepted")
			}
			if len(registry.nodeCalls) != 0 {
				t.Fatal("subscriber revocation used node-wide cancellation")
			}
			if replaced {
				if len(registry.streamCalls) != 0 || replacementCtx.Err() != nil || h.subs[node] == nil {
					t.Fatal("stale revoke or cleanup affected replacement")
				}
			} else if len(registry.streamCalls) != 1 || registry.streamCalls[0] != (revokeCall{node.String(), 41}) {
				t.Fatalf("scoped revoke calls = %v, want authenticated stream 41", registry.streamCalls)
			}
		})
	}
}
