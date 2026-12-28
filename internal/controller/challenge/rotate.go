package challenge

import (
	"context"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var _ transport.KeyRotator = (*Handler)(nil)

// RotateNodeKey stores the new keys of a node that proved its machine key on
// this stream. The store checks state and expiry again in its transaction, so
// a key that expired after the proof is refused (AB-13).
func (h *Handler) RotateNodeKey(ctx context.Context, session *transport.AuthenticatedSession, req *controlv1.RotateNodeKeyRequest) (*controlv1.SelfNode, error) {
	if session == nil || session.SelectedVersion.Minor < 3 {
		return nil, status.Error(codes.FailedPrecondition, "key rotation unavailable")
	}
	if err := controlproto.ValidateRotateNodeKeyRequest(req); err != nil {
		return nil, status.Error(codes.InvalidArgument, "malformed key rotation")
	}
	networkID, err := store.ParseID(session.NetworkID)
	if err != nil {
		return nil, status.Error(codes.PermissionDenied, "key rotation refused")
	}
	nodeID, err := store.ParseID(session.NodeID)
	if err != nil {
		return nil, status.Error(codes.PermissionDenied, "key rotation refused")
	}
	params := store.RotateNodeKeyParams{
		NetworkID: networkID, NodeID: nodeID, MachinePubKey: session.MachinePubKey,
		DiscoPubKey: new([32]byte), NowUnix: h.wallNow().UTC().Unix(),
	}
	copy(params.NodePubKey[:], req.GetNewNodePublicKey())
	copy(params.DiscoPubKey[:], req.GetNewDiscoPublicKey())
	params.Audit = store.AuditInput{
		Actor: "agent:machine-key", Action: store.AuditActionNodeKeyRotate, TargetType: "node", TargetID: &nodeID,
		Outcome: "success", MetadataJSON: "{}", OccurredAt: params.NowUnix,
	}
	rec, err := h.repo.RotateNodeKey(ctx, params)
	if err != nil {
		return nil, mapStoreErrorToStatus(err, "key rotation refused")
	}
	self := nodeRecordToSelfNode(*rec)
	if err := controlproto.ValidateSelfNode(self); err != nil {
		return nil, status.Error(codes.Internal, "key rotation refused")
	}
	return self, nil
}
