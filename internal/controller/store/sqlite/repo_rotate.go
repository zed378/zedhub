package sqlite

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/disco"
)

// RotateNodeKey replaces the WireGuard key (and disco key) of an active node
// whose current key is still usable, without extending its expiry (ADR-205 point 8, AB-13).
// The caller must already have verified the machine-key proof.
func (s *Store) RotateNodeKey(ctx context.Context, params store.RotateNodeKeyParams) (*store.NodeRecord, error) {
	if params.NetworkID.IsZero() || params.NodeID.IsZero() || params.MachinePubKey == ([32]byte{}) {
		return nil, fmt.Errorf("%w: invalid key rotation parameters", store.ErrInvalidInput)
	}
	if err := disco.ValidatePublicKey(params.NodePubKey[:]); err != nil {
		return nil, fmt.Errorf("%w: invalid node key", store.ErrInvalidInput)
	}
	if params.DiscoPubKey != nil {
		if err := disco.ValidatePublicKey(params.DiscoPubKey[:]); err != nil {
			return nil, fmt.Errorf("%w: invalid disco key", store.ErrInvalidInput)
		}
	}
	if err := params.Audit.Validate(); err != nil {
		return nil, err
	}

	var out *store.NodeRecord
	err := s.withWriteTx(ctx, "rotate node key", func(tx *sql.Tx) (err error) {
		out, err = s.rotateNodeKeyTx(ctx, tx, params)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) rotateNodeKeyTx(ctx context.Context, tx *sql.Tx, params store.RotateNodeKeyParams) (*store.NodeRecord, error) {
	rec, err := getNodeRecordTx(ctx, tx, params.NetworkID, params.NodeID)
	if err != nil {
		return nil, err
	}
	if rec.Node.MachinePubKey != params.MachinePubKey {
		return nil, store.ErrNotFound
	}
	if rec.Node.State != store.NodeStateActive {
		return nil, store.ErrInvalidTransition
	}
	// A key rotation never extends or bypasses expiry (AB-13).
	if !rec.ActiveKey.Usable(params.NowUnix) {
		return nil, store.ErrInvalidTransition
	}
	if rec.ActiveKey.NodePubKey == params.NodePubKey {
		if sameBytes32Ptr(rec.ActiveKey.DiscoPubKey, params.DiscoPubKey) {
			return rec, nil
		}
		return nil, store.ErrConflict
	}
	// Zero request ID matches every open join request; node ID lets the node keep its own disco key.
	if err := requireUnusedJoinKeysTx(ctx, tx, params.NetworkID, store.ID{}, &rec.Node.NodeID, params.NodePubKey, params.DiscoPubKey); err != nil {
		return nil, err
	}
	if err := replaceActiveNodeKeyTx(ctx, tx, params.NetworkID, rec.Node.NodeID, params.NodePubKey, params.DiscoPubKey, params.NowUnix, rec.ActiveKey.ExpiresAt); err != nil {
		return nil, err
	}
	if err := touchNodeTx(ctx, tx, params.NetworkID, rec.Node.NodeID, params.NowUnix); err != nil {
		return nil, err
	}
	audit := auditWithTarget(params.Audit, rec.Node.NodeID)
	return s.finishKeyChangeTx(ctx, tx, params.NetworkID, rec.Node.NodeID, store.NodeKeyRotateChangeKind, params.NowUnix, audit)
}

func sameBytes32Ptr(a, b *[32]byte) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}
