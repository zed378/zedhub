package netmap

import (
	"context"
	"errors"
	"slices"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/transport"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

var _ transport.DiscoService = (*Hub)(nil)

// SetDiscoKey registers the disco key of an authenticated node once (ADR-173).
func (h *Hub) SetDiscoKey(ctx context.Context, networkID, nodeID store.ID, key [32]byte) (bool, error) {
	now := h.now().UTC().Unix()
	_, err := h.repo.SetNodeDiscoKey(ctx, store.SetNodeDiscoKeyParams{
		NetworkID: networkID, NodeID: nodeID, DiscoPubKey: key, NowUnix: now,
		Audit: store.AuditInput{
			Actor: "agent:machine-key", Action: store.AuditActionNodeDiscoKeySet, TargetType: "node", TargetID: &nodeID,
			Outcome: "success", MetadataJSON: "{}", OccurredAt: now,
		},
	})
	if errors.Is(err, store.ErrConflict) {
		return false, nil
	}
	return err == nil, err
}

// MutuallyVisible uses the views that both nodes were last sent, so a hint never
// reaches a peer that the receiver does not know (AB-12, ADR-175).
func (h *Hub) MutuallyVisible(networkID, a, b store.ID) bool {
	return h.sees(networkID, a, b) && h.sees(networkID, b, a)
}

func (h *Hub) sees(networkID, viewer, peer store.ID) bool {
	h.subsMu.Lock()
	sub := h.subs[viewer]
	h.subsMu.Unlock()
	if sub == nil || sub.networkID != networkID {
		return false
	}
	sub.mu.Lock()
	defer sub.mu.Unlock()
	id := peer.String()
	return sub.initialized && slices.ContainsFunc(sub.lastView.GetPeers(), func(p *controlv1.PeerView) bool { return p.GetNodeId() == id })
}
