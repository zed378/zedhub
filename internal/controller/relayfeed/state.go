// Package relayfeed serves the controller side of the relay state feed (ADR-166, P2-04).
// It lives outside internal/relayproto so that the relay binary does not link the
// controller store.
package relayfeed

import (
	"fmt"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/relayproto"
	relayv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/relay/v1"
)

// WireState validates a backend-agnostic store.RelayFeedState and
// converts it to a wire RelayState with copied slices and pointers. It returns
// nil and an error on any invalid input (never a partial state).
func WireState(in store.RelayFeedState) (*relayv1.RelayState, error) {
	if in.Revision == 0 {
		return nil, fmt.Errorf("%w: revision must be non-zero", relayproto.ErrInvalidState)
	}
	if in.ControllerTimeUnix <= 0 {
		return nil, fmt.Errorf("%w: controller_time_unix_s must be positive", relayproto.ErrInvalidState)
	}
	if in.RevokedBeforeUnixS != nil && *in.RevokedBeforeUnixS <= 0 {
		return nil, fmt.Errorf("%w: revoked_before_unix_s must be positive when set", relayproto.ErrInvalidState)
	}
	if len(in.SigningKeys) > relayproto.MaxVerificationKeys {
		return nil, fmt.Errorf("%w: verification keys exceed %d", relayproto.ErrCollectionLimit, relayproto.MaxVerificationKeys)
	}
	if len(in.CompromisedKeyIDs) > relayproto.MaxCompromisedKeys {
		return nil, fmt.Errorf("%w: compromised_key_ids exceed %d", relayproto.ErrCollectionLimit, relayproto.MaxCompromisedKeys)
	}
	if len(in.Revocations) > relayproto.MaxBlockEntries {
		return nil, fmt.Errorf("%w: blocks exceed %d", relayproto.ErrCollectionLimit, relayproto.MaxBlockEntries)
	}

	keys := make([]*relayv1.RelayVerificationKey, 0, len(in.SigningKeys))
	for _, k := range in.SigningKeys {
		// Retired or compromised keys must never be advertised as verification keys.
		if k.RetiredAt != nil || k.CompromisedAt != nil {
			return nil, fmt.Errorf("%w: retired or compromised key in signing keys", relayproto.ErrInvalidState)
		}
		kid := make([]byte, relayproto.KeyIDSize)
		copy(kid, k.KeyID[:])
		pub := make([]byte, relayproto.PublicKeySize)
		copy(pub, k.PublicKey[:])
		vk := &relayv1.RelayVerificationKey{
			KeyId:     kid,
			PublicKey: pub,
		}
		if k.VerifyUntil != nil {
			notAfter := *k.VerifyUntil
			vk.NotAfterUnixS = &notAfter
		}
		keys = append(keys, vk)
	}

	compromised := make([][]byte, 0, len(in.CompromisedKeyIDs))
	for _, id := range in.CompromisedKeyIDs {
		buf := make([]byte, relayproto.KeyIDSize)
		copy(buf, id[:])
		compromised = append(compromised, buf)
	}

	blocks := make([]*relayv1.RelayBlock, 0, len(in.Revocations))
	for _, r := range in.Revocations {
		if r.NetworkID.IsZero() || r.NodeID.IsZero() {
			return nil, fmt.Errorf("%w: zero revocation identifier", relayproto.ErrInvalidState)
		}
		if r.Reason != "" && !r.Reason.IsValid() {
			return nil, fmt.Errorf("%w: invalid revocation reason", relayproto.ErrInvalidState)
		}
		blocks = append(blocks, &relayv1.RelayBlock{
			NetworkId:          r.NetworkID.String(),
			NodeId:             r.NodeID.String(),
			RevokedBeforeUnixS: r.RevokedBeforeUnixS,
		})
	}

	out := &relayv1.RelayState{
		Revision:            in.Revision,
		Keys:                keys,
		CompromisedKeyIds:   compromised,
		Blocks:              blocks,
		ControllerTimeUnixS: in.ControllerTimeUnix,
	}
	if in.RevokedBeforeUnixS != nil {
		cutoff := *in.RevokedBeforeUnixS
		out.RevokedBeforeUnixS = &cutoff
	}

	if err := relayproto.ValidateRelayState(out); err != nil {
		return nil, err
	}
	return out, nil
}
