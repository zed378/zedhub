package keys

import (
	"errors"
	"testing"

	"github.com/zed378/zedhub/internal/relayproto"
)

func TestSignRelayProof(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatal("generate identity")
	}
	p := relayproto.ProofTranscriptParams{
		SelectedMajor: relayproto.RelaySupportedMajor,
		SelectedMinor: relayproto.RelaySupportedMinor,
		RelayID:       "11111111-1111-4111-8111-111111111111",
		NetworkID:     "22222222-2222-4222-8222-222222222222",
		SourceNodeID:  "33333333-3333-4333-8333-333333333333",
	}
	p.EKM[0], p.ServerNonce[0], p.TokenSHA256[0] = 1, 2, 3
	sig, err := id.SignRelayProof(p)
	if err != nil {
		t.Fatal("sign proof")
	}
	if err := relayproto.VerifyProof(id.PublicKeys().Machine, p, sig); err != nil {
		t.Fatal("proof does not verify with the machine key")
	}
	other := p
	other.ServerNonce[0] ^= 1
	if relayproto.VerifyProof(id.PublicKeys().Machine, other, sig) == nil {
		t.Fatal("proof verifies for another nonce")
	}

	p.RelayID = "not-a-uuid"
	if _, err := id.SignRelayProof(p); err == nil {
		t.Fatal("invalid transcript was signed")
	}
	if _, err := (*Identity)(nil).SignRelayProof(other); !errors.Is(err, ErrMachineKeyUnavailable) {
		t.Fatal("missing identity did not fail closed")
	}
}
