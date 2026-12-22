package relayfeed

import (
	"crypto/ed25519"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/relayproto"
	"github.com/zed378/zedhub/internal/relaytoken"
)

const (
	testControllerID = "controller.test"
	testRelayID      = "55555555-5555-4555-8555-555555555555"
	testNetworkID    = "11111111-1111-4111-8111-111111111111"
	testNodeID       = "22222222-2222-4222-8222-222222222222"
	testTimeUnix     = int64(1770000000)
)

func syntheticPubKey(seedStart byte) ([relayproto.PublicKeySize]byte, [relayproto.KeyIDSize]byte, ed25519.PrivateKey) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = seedStart + byte(i)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	var pub [relayproto.PublicKeySize]byte
	copy(pub[:], priv[ed25519.SeedSize:])
	return pub, relaytoken.KeyID(pub), priv
}

func TestWireStateConvertsToVerifierState(t *testing.T) {
	pub1, kid1, _ := syntheticPubKey(0x10)
	_, compKID, _ := syntheticPubKey(0x30)
	netID, err := store.ParseID(testNetworkID)
	if err != nil {
		t.Fatal(err)
	}
	nodeID, err := store.ParseID(testNodeID)
	if err != nil {
		t.Fatal(err)
	}
	cutoff := testTimeUnix
	notAfter := testTimeUnix + 600

	in := store.RelayFeedState{
		Revision: 42,
		SigningKeys: []store.RelaySigningKey{
			{
				KeyID:       kid1,
				PublicKey:   pub1,
				CreatedAt:   testTimeUnix - 60,
				ActivateAt:  testTimeUnix,
				VerifyUntil: &notAfter,
			},
		},
		CompromisedKeyIDs: [][store.RelayKeyIDLength]byte{compKID},
		Revocations: []store.RelayRevocation{
			{
				NetworkID:          netID,
				NodeID:             nodeID,
				RevokedBeforeUnixS: testTimeUnix - 10,
				Reason:             store.RelayRevocationNodeDisabled,
			},
		},
		RevokedBeforeUnixS: &cutoff,
		ControllerTimeUnix: testTimeUnix,
	}

	wireState, err := WireState(in)
	if err != nil {
		t.Fatalf("WireState failed: %v", err)
	}
	// Mutating input pointers must not affect wireState.
	notAfter = 1
	cutoff = 2
	if wireState.Keys[0].GetNotAfterUnixS() != testTimeUnix+600 || wireState.GetRevokedBeforeUnixS() != testTimeUnix {
		t.Fatal("WireState aliased input pointers")
	}

	tokState, err := relayproto.ToRelayTokenState(wireState, testRelayID, testControllerID)
	if err != nil {
		t.Fatalf("relayproto.ToRelayTokenState failed: %v", err)
	}
	if tokState.Revision != 42 || tokState.RelayID != testRelayID || tokState.ControllerID != testControllerID {
		t.Fatalf("unexpected header: %+v", tokState)
	}
	if len(tokState.Keys) != 1 || !tokState.Keys[0].HasNotAfter || tokState.Keys[0].NotAfter != testTimeUnix+600 {
		t.Fatalf("unexpected keys: %+v", tokState.Keys)
	}
	if len(tokState.CompromisedKeys) != 1 || tokState.CompromisedKeys[0] != compKID {
		t.Fatalf("unexpected compromised keys: %+v", tokState.CompromisedKeys)
	}
	if len(tokState.Blocks) != 1 || tokState.Blocks[0].NetworkID != testNetworkID || tokState.Blocks[0].NodeID != testNodeID {
		t.Fatalf("unexpected blocks: %+v", tokState.Blocks)
	}
	if !tokState.HasGlobalCutoff || tokState.GlobalCutoff != testTimeUnix {
		t.Fatalf("unexpected global cutoff: %v %d", tokState.HasGlobalCutoff, tokState.GlobalCutoff)
	}

	// Converted state must be accepted by relaytoken.Verifier.SetState.
	v := relaytoken.NewVerifier()
	if err := v.SetState(tokState); err != nil {
		t.Fatalf("relaytoken.Verifier.SetState rejected converted state: %v", err)
	}

	// Retired or compromised signing key inside SigningKeys must be refused with nil result.
	retired := in
	retiredAt := testTimeUnix
	retired.SigningKeys = []store.RelaySigningKey{{KeyID: kid1, PublicKey: pub1, RetiredAt: &retiredAt}}
	if got, err := WireState(retired); err == nil || got != nil {
		t.Fatalf("expected error and nil result for retired key, got (%v, %v)", got, err)
	}

	overlap := in
	overlap.CompromisedKeyIDs = [][store.RelayKeyIDLength]byte{kid1}
	if got, err := WireState(overlap); err == nil || got != nil {
		t.Fatalf("expected error and nil result for compromised overlap, got (%v, %v)", got, err)
	}

	badReason := in
	badReason.Revocations = []store.RelayRevocation{{NetworkID: netID, NodeID: nodeID, RevokedBeforeUnixS: testTimeUnix, Reason: "bogus"}}
	if got, err := WireState(badReason); err == nil || got != nil {
		t.Fatalf("expected error and nil result for bogus reason, got (%v, %v)", got, err)
	}

	// Invalid relayID / controllerID return zero State and error.
	if st, err := relayproto.ToRelayTokenState(wireState, "BAD-UUID", testControllerID); err == nil || st.Revision != 0 {
		t.Fatalf("expected error and empty state for bad relayID, got (%+v, %v)", st, err)
	}
	if st, err := relayproto.ToRelayTokenState(wireState, testRelayID, ""); err == nil || st.Revision != 0 {
		t.Fatalf("expected error and empty state for empty controllerID, got (%+v, %v)", st, err)
	}
}
