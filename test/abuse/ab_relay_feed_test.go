package abuse_test

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"testing"

	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/relayproto"
	"github.com/zed378/zedhub/internal/relaytoken"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	relayv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/relay/v1"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

const (
	feedTestControllerID      = "controller.feed.abuse.test"
	feedTestOtherControllerID = "controller.other.abuse.test"
	feedTestRelayID           = "77777777-7777-4777-8777-777777777777"
	feedTestOtherRelayID      = "88888888-8888-4888-8888-888888888888"
	feedTestNetworkID         = "11111111-1111-4111-8111-111111111111"
	feedTestTimeUnix          = int64(1770000000)
)

func feedSyntheticKey(start byte) (ed25519.PrivateKey, [relayproto.PublicKeySize]byte, [relayproto.KeyIDSize]byte) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = start + byte(i)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	var pub [relayproto.PublicKeySize]byte
	copy(pub[:], priv[ed25519.SeedSize:])
	return priv, pub, relaytoken.KeyID(pub)
}

func feedNonce(start byte) [relayproto.NonceSize]byte {
	var n [relayproto.NonceSize]byte
	for i := range n {
		n[i] = start + byte(i)
	}
	return n
}

func TestAB08_RelayFeed_ForgedOrReplayedProofRefused(t *testing.T) {
	priv, pub, _ := feedSyntheticKey(0x11)
	otherPriv, _, _ := feedSyntheticKey(0x55)

	nonce := feedNonce(0x01)
	otherNonce := feedNonce(0x99)

	expected := relayproto.ChallengeTranscriptParams{
		ControllerID:  feedTestControllerID,
		RelayID:       feedTestRelayID,
		Nonce:         nonce,
		SelectedMajor: 1,
		SelectedMinor: 0,
	}

	validSig, err := relayproto.SignChallenge(priv, expected)
	if err != nil {
		t.Fatalf("SignChallenge valid: %v", err)
	}
	if err := relayproto.VerifyChallenge(pub, expected, validSig); err != nil {
		t.Fatalf("VerifyChallenge valid: %v", err)
	}

	// Replayed proof signed for a different nonce.
	otherNonceSig, err := relayproto.SignChallenge(priv, relayproto.ChallengeTranscriptParams{
		ControllerID:  feedTestControllerID,
		RelayID:       feedTestRelayID,
		Nonce:         otherNonce,
		SelectedMajor: 1,
		SelectedMinor: 0,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Proof signed for a different relay.
	otherRelaySig, err := relayproto.SignChallenge(priv, relayproto.ChallengeTranscriptParams{
		ControllerID:  feedTestControllerID,
		RelayID:       feedTestOtherRelayID,
		Nonce:         nonce,
		SelectedMajor: 1,
		SelectedMinor: 0,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Proof signed for a different controller.
	otherCtrlSig, err := relayproto.SignChallenge(priv, relayproto.ChallengeTranscriptParams{
		ControllerID:  feedTestOtherControllerID,
		RelayID:       feedTestRelayID,
		Nonce:         nonce,
		SelectedMajor: 1,
		SelectedMinor: 0,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Proof signed with a different key.
	otherKeySig, err := relayproto.SignChallenge(otherPriv, expected)
	if err != nil {
		t.Fatal(err)
	}

	// Proof signed over the P1 node challenge transcript (cross-domain confusion).
	nodeTranscript, err := controlproto.BuildChallengeTranscript(controlproto.ChallengeTranscriptParams{
		Nonce:         nonce,
		MachinePubKey: pub,
		ControllerID:  feedTestControllerID,
		NetworkID:     feedTestNetworkID,
		NodeID:        feedTestRelayID,
		Operation:     controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
		SelectedMajor: 1,
		SelectedMinor: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	var nodeTranscriptSig [relayproto.SignatureSize]byte
	copy(nodeTranscriptSig[:], ed25519.Sign(priv, nodeTranscript))

	tamperedSig := validSig
	tamperedSig[relayproto.SignatureSize-1] ^= 0x80

	for _, tc := range []struct {
		name string
		sig  [relayproto.SignatureSize]byte
	}{
		{"other nonce", otherNonceSig},
		{"other relay", otherRelaySig},
		{"other controller", otherCtrlSig},
		{"other key", otherKeySig},
		{"node transcript", nodeTranscriptSig},
		{"tampered bit", tamperedSig},
	} {
		if err := relayproto.VerifyChallenge(pub, expected, tc.sig); !errors.Is(err, relayproto.ErrInvalidSignature) {
			t.Fatalf("%s: err=%v, want ErrInvalidSignature", tc.name, err)
		}
	}
}

func TestAB04_RelayFeed_OversizeAndUnknownRefused(t *testing.T) {
	// Oversized frames refused before unmarshaling.
	if _, err := relayproto.DecodeRelayHello(make([]byte, relayproto.MaxHelloMessageBytes+1)); !errors.Is(err, relayproto.ErrMessageTooLarge) {
		t.Fatalf("oversize hello err=%v, want ErrMessageTooLarge", err)
	}
	if _, err := relayproto.DecodeRelayChallenge(make([]byte, relayproto.MaxChallengeMessageBytes+1)); !errors.Is(err, relayproto.ErrMessageTooLarge) {
		t.Fatalf("oversize challenge err=%v, want ErrMessageTooLarge", err)
	}
	if _, err := relayproto.DecodeRelayProof(make([]byte, relayproto.MaxProofMessageBytes+1)); !errors.Is(err, relayproto.ErrMessageTooLarge) {
		t.Fatalf("oversize proof err=%v, want ErrMessageTooLarge", err)
	}
	if _, err := relayproto.DecodeRelayState(make([]byte, relayproto.MaxStateMessageBytes+1)); !errors.Is(err, relayproto.ErrMessageTooLarge) {
		t.Fatalf("oversize state err=%v, want ErrMessageTooLarge", err)
	}

	// Unknown field injected into RelayState must be refused by prescan.
	_, pub, kid := feedSyntheticKey(0x22)
	_, _, compKID := feedSyntheticKey(0x33)
	state := &relayv1.RelayState{
		Revision:            1,
		Keys:                []*relayv1.RelayVerificationKey{{KeyId: kid[:], PublicKey: pub[:]}},
		CompromisedKeyIds:   [][]byte{compKID[:]},
		Blocks:              []*relayv1.RelayBlock{{NetworkId: feedTestNetworkID, NodeId: feedTestRelayID, RevokedBeforeUnixS: feedTestTimeUnix}},
		ControllerTimeUnixS: feedTestTimeUnix,
	}
	stateRaw, err := proto.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	stateRaw = protowire.AppendTag(stateRaw, 42, protowire.VarintType)
	stateRaw = protowire.AppendVarint(stateRaw, 1)
	var env []byte
	env = protowire.AppendTag(env, 2, protowire.BytesType)
	env = protowire.AppendBytes(env, stateRaw)
	if _, err := relayproto.DecodeRelayState(env); !errors.Is(err, relayproto.ErrMalformedMessage) {
		t.Fatalf("unknown field in state err=%v, want ErrMalformedMessage", err)
	}

	// Compromised key overlapping active verification key must be refused.
	overlap := proto.Clone(state).(*relayv1.RelayState)
	overlap.CompromisedKeyIds = [][]byte{kid[:]}
	overlapEnv, err := proto.Marshal(&relayv1.FetchStateResponse{
		Payload: &relayv1.FetchStateResponse_State{State: overlap},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := relayproto.DecodeRelayState(overlapEnv); err == nil {
		t.Fatal("accepted state with compromised key also in verification keys")
	}

	// Block count over 4096 must be refused with ErrCollectionLimit.
	overBlocks := proto.Clone(state).(*relayv1.RelayState)
	overBlocks.Blocks = make([]*relayv1.RelayBlock, relayproto.MaxBlockEntries+1)
	for i := range overBlocks.Blocks {
		overBlocks.Blocks[i] = &relayv1.RelayBlock{
			NetworkId:          feedTestNetworkID,
			NodeId:             fmt.Sprintf("00000000-0000-4000-8000-%012x", i+1),
			RevokedBeforeUnixS: feedTestTimeUnix,
		}
	}
	overEnv, err := proto.Marshal(&relayv1.FetchStateResponse{
		Payload: &relayv1.FetchStateResponse_State{State: overBlocks},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := relayproto.DecodeRelayState(overEnv); !errors.Is(err, relayproto.ErrCollectionLimit) {
		t.Fatalf("4097 blocks err=%v, want ErrCollectionLimit", err)
	}

	// Wrong message kind in expected direction must be refused.
	proofEnv, err := proto.Marshal(&relayv1.FetchStateRequest{
		Payload: &relayv1.FetchStateRequest_Proof{Proof: &relayv1.RelayProof{Signature: make([]byte, relayproto.SignatureSize)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := relayproto.DecodeRelayHello(proofEnv); !errors.Is(err, relayproto.ErrMalformedMessage) {
		t.Fatalf("proof decoded as hello err=%v, want ErrMalformedMessage", err)
	}
}
