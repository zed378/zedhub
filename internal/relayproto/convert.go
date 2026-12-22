package relayproto

import (
	"fmt"

	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/relaytoken"
	relayv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/relay/v1"
)

// ToRelayTokenState validates a wire RelayState along with relayID and
// controllerID and converts it into a fresh relaytoken.State with copied data.
// On any error it returns a zero State (never a partial result).
func ToRelayTokenState(s *relayv1.RelayState, relayID, controllerID string) (relaytoken.State, error) {
	if err := controlproto.ValidateCanonicalUUID(relayID); err != nil {
		return relaytoken.State{}, fmt.Errorf("%w: invalid relay_id", ErrInvalidField)
	}
	if err := controlproto.ValidateOpaqueID(controllerID, 1, MaxControllerIDBytes); err != nil {
		return relaytoken.State{}, fmt.Errorf("%w: invalid controller_id", ErrInvalidField)
	}
	if err := ValidateRelayState(s); err != nil {
		return relaytoken.State{}, err
	}

	out := relaytoken.State{
		Revision:     s.Revision,
		RelayID:      relayID,
		ControllerID: controllerID,
	}
	if s.RevokedBeforeUnixS != nil {
		out.HasGlobalCutoff = true
		out.GlobalCutoff = *s.RevokedBeforeUnixS
	}
	if len(s.Keys) > 0 {
		out.Keys = make([]relaytoken.VerificationKey, 0, len(s.Keys))
		for _, k := range s.Keys {
			var vk relaytoken.VerificationKey
			copy(vk.KeyID[:], k.KeyId)
			copy(vk.PublicKey[:], k.PublicKey)
			if k.NotAfterUnixS != nil {
				vk.HasNotAfter = true
				vk.NotAfter = *k.NotAfterUnixS
			}
			out.Keys = append(out.Keys, vk)
		}
	}
	if len(s.CompromisedKeyIds) > 0 {
		out.CompromisedKeys = make([][relaytoken.KeyIDSize]byte, 0, len(s.CompromisedKeyIds))
		for _, rawID := range s.CompromisedKeyIds {
			var kid [relaytoken.KeyIDSize]byte
			copy(kid[:], rawID)
			out.CompromisedKeys = append(out.CompromisedKeys, kid)
		}
	}
	if len(s.Blocks) > 0 {
		out.Blocks = make([]relaytoken.BlockEntry, 0, len(s.Blocks))
		for _, b := range s.Blocks {
			out.Blocks = append(out.Blocks, relaytoken.BlockEntry{
				NetworkID:     b.NetworkId,
				NodeID:        b.NodeId,
				RevokedBefore: b.RevokedBeforeUnixS,
			})
		}
	}
	return out, nil
}
