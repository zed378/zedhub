package abuse_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/relaytoken"
)

const (
	abControllerID = "controller.abuse.test"
	abRelayID      = "55555555-5555-4555-8555-555555555555"
	abOtherRelayID = "66666666-6666-4666-8666-666666666666"
	abNetworkID    = "11111111-1111-4111-8111-111111111111"
	abOtherNetID   = "44444444-4444-4444-8444-444444444444"
	abSourceID     = "22222222-2222-4222-8222-222222222222"
	abDestID       = "33333333-3333-4333-8333-333333333333"
	abIssuedAt     = int64(1770000000)
	abExpiresAt    = int64(1770000300)
	abSessionMax   = int64(1770086400)
)

func abSyntheticKey(start byte) (ed25519.PrivateKey, [relaytoken.PublicKeySize]byte, [relaytoken.KeyIDSize]byte) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = start + byte(i)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	var pub [relaytoken.PublicKeySize]byte
	copy(pub[:], priv[ed25519.SeedSize:])
	return priv, pub, relaytoken.KeyID(pub)
}

func abClaims(keyID [relaytoken.KeyIDSize]byte, tid byte) relaytoken.Claims {
	var tokenID [relaytoken.TokenIDSize]byte
	for i := range tokenID {
		tokenID[i] = tid + byte(i)
	}
	var srcMach, srcPub, dstPub [32]byte
	for i := range srcPub {
		srcMach[i] = 0x33
		srcPub[i] = 0x11
		dstPub[i] = 0x22
	}
	return relaytoken.Claims{
		Version:             relaytoken.Version,
		KeyID:               keyID,
		TokenID:             tokenID,
		ControllerID:        abControllerID,
		RelayID:             abRelayID,
		NetworkID:           abNetworkID,
		SourceNodeID:        abSourceID,
		SourceMachinePubKey: srcMach,
		SourceNodePubKey:    srcPub,
		DestNodeID:          abDestID,
		DestNodePubKey:      dstPub,
		TransportScope:      relaytoken.TransportScopeTCPTLS,
		IssuedAt:            abIssuedAt,
		NotBefore:           abIssuedAt,
		ExpiresAt:           abExpiresAt,
		SessionMax:          abSessionMax,
	}
}

func abAcceptProof(relaytoken.Claims) error { return nil }

func abAdmit(v *relaytoken.Verifier, wire []byte, now time.Time) (relaytoken.Admission, error) {
	return v.AdmitWithProof(wire, now, abAcceptProof)
}

func abSignWire(t *testing.T, priv ed25519.PrivateKey, c relaytoken.Claims) []byte {
	t.Helper()
	tok, err := c.Sign(priv)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	wire, ok := tok.Bytes()
	if !ok {
		t.Fatalf("Token.Bytes failed")
	}
	return wire
}

func abState(rev uint64, keyID [relaytoken.KeyIDSize]byte, pub [relaytoken.PublicKeySize]byte) relaytoken.State {
	return relaytoken.State{
		Revision:     rev,
		RelayID:      abRelayID,
		ControllerID: abControllerID,
		Keys:         []relaytoken.VerificationKey{{KeyID: keyID, PublicKey: pub}},
	}
}

func TestAB08_RelayToken_MissingForgedExpiredWrongScope(t *testing.T) {
	priv, pub, keyID := abSyntheticKey(0x10)
	otherPriv, _, otherKeyID := abSyntheticKey(0x40)
	mono := time.Unix(500, 0)
	v := relaytoken.NewVerifier(relaytoken.WithMonotonicClock(func() time.Time { return mono }))
	now := time.Unix(abIssuedAt+10, 0)

	wire := abSignWire(t, priv, abClaims(keyID, 0x01))

	// Refused before any state is loaded.
	if _, err := abAdmit(v, wire, now); err != relaytoken.ErrRefused {
		t.Fatalf("unset state: got %v, want ErrRefused", err)
	}
	if err := v.SetState(abState(1, keyID, pub)); err != nil {
		t.Fatal(err)
	}

	// Missing, truncated, oversized.
	if _, err := abAdmit(v, nil, now); err != relaytoken.ErrMalformed {
		t.Fatalf("nil token: got %v", err)
	}
	if _, err := abAdmit(v, wire[:100], now); err != relaytoken.ErrMalformed {
		t.Fatalf("truncated token: got %v", err)
	}
	if _, err := abAdmit(v, make([]byte, relaytoken.MaxWireBytes+1), now); err != relaytoken.ErrMalformed {
		t.Fatalf("oversized token: got %v", err)
	}

	// Forged signature.
	forged := append([]byte(nil), wire...)
	forged[len(forged)-1] ^= 0x01
	if _, err := abAdmit(v, forged, now); err != relaytoken.ErrRefused {
		t.Fatalf("forged signature: got %v", err)
	}

	// Bit flip inside source_machine_pubkey breaks signature (ADR-176).
	machFlip := append([]byte(nil), wire...)
	machOff := len(machFlip) - relaytoken.SignatureSize - 4*8 - 1 - 32 - 38 - 32 - 1
	machFlip[machOff] ^= 0x01
	if _, err := abAdmit(v, machFlip, now); err != relaytoken.ErrRefused {
		t.Fatalf("machine key bit flip: got %v", err)
	}

	// All-zero machine key is malformed (ADR-176).
	cZeroMach := abClaims(keyID, 0x09)
	cZeroMach.SourceMachinePubKey = [relaytoken.PublicKeySize]byte{}
	if _, err := cZeroMach.Sign(priv); err != relaytoken.ErrMalformed {
		t.Fatalf("zero machine key accepted: got %v", err)
	}

	// Nil proof callback is refused without panic (ADR-176).
	if _, err := v.AdmitWithProof(wire, now, nil); err != relaytoken.ErrRefused {
		t.Fatalf("nil proof callback: got %v", err)
	}

	// Unknown signing key.
	if _, err := abAdmit(v, abSignWire(t, otherPriv, abClaims(otherKeyID, 0x02)), now); err != relaytoken.ErrRefused {
		t.Fatalf("unknown key: got %v", err)
	}

	// Wrong relay audience and wrong controller ID.
	cWrongRelay := abClaims(keyID, 0x03)
	cWrongRelay.RelayID = abOtherRelayID
	if _, err := abAdmit(v, abSignWire(t, priv, cWrongRelay), now); err != relaytoken.ErrRefused {
		t.Fatalf("wrong relay_id: got %v", err)
	}
	cWrongCtrl := abClaims(keyID, 0x04)
	cWrongCtrl.ControllerID = "other.controller.test"
	if _, err := abAdmit(v, abSignWire(t, priv, cWrongCtrl), now); err != relaytoken.ErrRefused {
		t.Fatalf("wrong controller_id: got %v", err)
	}

	// Wrong transport scope (ADR-168: TCP/TLS 0x01 only).
	scopeOff := len(wire) - relaytoken.SignatureSize - 4*8 - 1
	for _, scope := range []byte{0x00, 0x02, 0x03, 0x04, 0xff} {
		mut := append([]byte(nil), wire...)
		mut[scopeOff] = scope
		if _, err := abAdmit(v, mut, now); err != relaytoken.ErrMalformed {
			t.Fatalf("scope 0x%02x: got %v, want ErrMalformed", scope, err)
		}
	}

	// Expired and not-yet-valid tokens.
	if _, err := abAdmit(v, wire, time.Unix(abExpiresAt+relaytoken.MaxClockSkewSeconds, 0)); err != relaytoken.ErrRefused {
		t.Fatalf("expired token: got %v", err)
	}
	if _, err := abAdmit(v, wire, time.Unix(abIssuedAt-relaytoken.MaxClockSkewSeconds-1, 0)); err != relaytoken.ErrRefused {
		t.Fatalf("early token: got %v", err)
	}

	// Stale state refuses even valid token.
	mono = mono.Add(relaytoken.MaxStateAge + time.Second)
	if _, err := abAdmit(v, wire, now); err != relaytoken.ErrRefused {
		t.Fatalf("stale state: got %v", err)
	}
}

func TestAB08_RelayToken_ReplaySingleUse(t *testing.T) {
	priv, pub, keyID := abSyntheticKey(0x20)
	cache := relaytoken.NewReplayCache()
	v := relaytoken.NewVerifier(relaytoken.WithReplayCache(cache))
	if err := v.SetState(abState(1, keyID, pub)); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(abIssuedAt+10, 0)
	wire := abSignWire(t, priv, abClaims(keyID, 0x10))

	// Invalid submission does not consume cache slot.
	bad := append([]byte(nil), wire...)
	bad[len(bad)-2] ^= 0x80
	if _, err := abAdmit(v, bad, now); err != relaytoken.ErrRefused {
		t.Fatalf("bad signature: got %v", err)
	}
	if cache.Len() != 0 {
		t.Fatalf("bad signature polluted cache: len=%d", cache.Len())
	}

	// Failed proof does not consume token_id (SC-P205-04).
	if _, err := v.AdmitWithProof(wire, now, func(relaytoken.Claims) error { return relaytoken.ErrRefused }); err != relaytoken.ErrRefused {
		t.Fatalf("failed proof: got %v", err)
	}
	if cache.Len() != 0 {
		t.Fatalf("failed proof polluted cache: len=%d", cache.Len())
	}

	// Concurrent replay admits strictly once.
	const n = 24
	var okCount atomic.Int32
	gate := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			<-gate
			if _, err := abAdmit(v, wire, now); err == nil {
				okCount.Add(1)
			}
		}()
	}
	close(gate)
	wg.Wait()
	if okCount.Load() != 1 {
		t.Fatalf("concurrent replay admitted %d, want 1", okCount.Load())
	}
	if _, err := abAdmit(v, wire, now); err != relaytoken.ErrRefused {
		t.Fatalf("sequential replay admitted: %v", err)
	}
}

func TestAB08_RelayToken_RevokedListAndActiveSessionCutoff(t *testing.T) {
	priv, pub, keyID := abSyntheticKey(0x30)
	v := NewVerifierWithState(t, abState(1, keyID, pub))
	now := time.Unix(abIssuedAt+10, 0)

	adm, err := abAdmit(v, abSignWire(t, priv, abClaims(keyID, 0x01)), now)
	if err != nil {
		t.Fatal(err)
	}

	// Cross-network block does not end session.
	st := abState(2, keyID, pub)
	st.Blocks = []relaytoken.BlockEntry{{NetworkID: abOtherNetID, NodeID: abSourceID, RevokedBefore: abIssuedAt + 10}}
	if err := v.SetState(st); err != nil {
		t.Fatal(err)
	}
	if v.Revoked(adm) {
		t.Fatalf("cross-network block falsely revoked session")
	}

	// Same-network source block ends open session and refuses new tokens.
	st.Revision = 3
	st.Blocks = []relaytoken.BlockEntry{{NetworkID: abNetworkID, NodeID: abSourceID, RevokedBefore: abIssuedAt}}
	if err := v.SetState(st); err != nil {
		t.Fatal(err)
	}
	if !v.Revoked(adm) {
		t.Fatalf("source block did not revoke open session")
	}
	if _, err := abAdmit(v, abSignWire(t, priv, abClaims(keyID, 0x02)), now); err != relaytoken.ErrRefused {
		t.Fatalf("revoked source token admitted: %v", err)
	}

	// Global cutoff ends open session and refuses pre-cutoff tokens.
	st.Revision = 4
	st.Blocks = nil
	st.HasGlobalCutoff = true
	st.GlobalCutoff = abIssuedAt
	if err := v.SetState(st); err != nil {
		t.Fatal(err)
	}
	if !v.Revoked(adm) {
		t.Fatalf("global cutoff did not revoke open session")
	}
	if _, err := abAdmit(v, abSignWire(t, priv, abClaims(keyID, 0x03)), now); err != relaytoken.ErrRefused {
		t.Fatalf("pre-global-cutoff token admitted: %v", err)
	}
}

func TestAB08_RelayToken_RotationOverlapAndCompromiseZeroOverlap(t *testing.T) {
	priv1, pub1, keyID1 := abSyntheticKey(0x50)
	priv2, pub2, keyID2 := abSyntheticKey(0x70)
	v := NewVerifierWithState(t, abState(1, keyID1, pub1))
	now := time.Unix(abIssuedAt+10, 0)

	admK1, err := abAdmit(v, abSignWire(t, priv1, abClaims(keyID1, 0x01)), now)
	if err != nil {
		t.Fatal(err)
	}

	// Overlap accepts both K1 and K2.
	if err := v.SetState(relaytoken.State{
		Revision:     2,
		RelayID:      abRelayID,
		ControllerID: abControllerID,
		Keys: []relaytoken.VerificationKey{
			{KeyID: keyID1, PublicKey: pub1, HasNotAfter: true, NotAfter: abIssuedAt + 120},
			{KeyID: keyID2, PublicKey: pub2},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := abAdmit(v, abSignWire(t, priv1, abClaims(keyID1, 0x02)), now); err != nil {
		t.Fatalf("K1 refused in overlap: %v", err)
	}
	if _, err := abAdmit(v, abSignWire(t, priv2, abClaims(keyID2, 0x03)), now); err != nil {
		t.Fatalf("K2 refused in overlap: %v", err)
	}
	// Past not_after rejects K1.
	if _, err := abAdmit(v, abSignWire(t, priv1, abClaims(keyID1, 0x04)), time.Unix(abIssuedAt+120, 0)); err != relaytoken.ErrRefused {
		t.Fatalf("expired K1 admitted: %v", err)
	}

	// Normal retirement removes K1 without ending open session (section 14.2).
	if err := v.SetState(abState(3, keyID2, pub2)); err != nil {
		t.Fatal(err)
	}
	if _, err := abAdmit(v, abSignWire(t, priv1, abClaims(keyID1, 0x05)), now); err != relaytoken.ErrRefused {
		t.Fatalf("retired K1 admitted: %v", err)
	}
	if v.Revoked(admK1) {
		t.Fatalf("normal rotation killed open K1 session")
	}

	// Naming K1 as compromised ends its open session at once and leaves K2's
	// session alone, whatever issue time the holder of K1 wrote in the token.
	admK2, err := abAdmit(v, abSignWire(t, priv2, abClaims(keyID2, 0x06)), now)
	if err != nil {
		t.Fatal(err)
	}
	stComp := abState(4, keyID2, pub2)
	stComp.CompromisedKeys = [][relaytoken.KeyIDSize]byte{keyID1}
	if err := v.SetState(stComp); err != nil {
		t.Fatal(err)
	}
	if !v.Revoked(admK1) {
		t.Fatalf("compromised K1 did not end its open session")
	}
	if v.Revoked(admK2) {
		t.Fatalf("compromised K1 ended a session admitted under K2")
	}
}

func TestAB08_RelayToken_NodePairCrossPeerDenied(t *testing.T) {
	priv, pub, keyID := abSyntheticKey(0x80)
	v := NewVerifierWithState(t, abState(1, keyID, pub))
	now := time.Unix(abIssuedAt+10, 0)

	c := abClaims(keyID, 0x20)
	wire := abSignWire(t, priv, c)
	adm, err := abAdmit(v, wire, now)
	if err != nil {
		t.Fatal(err)
	}
	if adm.NetworkID != abNetworkID || adm.SourceNodeID != abSourceID || adm.DestNodeID != abDestID ||
		adm.SourceMachinePubKey != c.SourceMachinePubKey || adm.SourceNodePubKey != c.SourceNodePubKey || adm.DestNodePubKey != c.DestNodePubKey {
		t.Fatalf("admission did not preserve exact bound pair and keys")
	}

	// PAIR_ADMIT mismatch refuses without consuming token_id (P2-05 section 13.5).
	c2 := abClaims(keyID, 0x22)
	wire2 := abSignWire(t, priv, c2)
	badID := adm.Identity()
	badID.SourceMachinePubKey[0] ^= 0x01
	if _, err := v.AdmitPair(wire2, now, badID); err != relaytoken.ErrRefused {
		t.Fatalf("mismatched second pair admitted: %v", err)
	}
	if _, err := v.AdmitPair(wire2, now, adm.Identity()); err != nil {
		t.Fatalf("valid second pair refused after mismatch: %v", err)
	}

	// Self-pair is malformed.
	cSelf := abClaims(keyID, 0x21)
	cSelf.DestNodeID = cSelf.SourceNodeID
	if _, err := cSelf.Sign(priv); err != relaytoken.ErrMalformed {
		t.Fatalf("self pair accepted: %v", err)
	}

	// Substituting dest_node_id in wire breaks signature and is refused.
	tampered := append([]byte(nil), wire...)
	destStart := len(tampered) - relaytoken.SignatureSize - 32 - 1 - 32 - 36
	tampered[destStart] = '9'
	if _, err := abAdmit(v, tampered, now); err != relaytoken.ErrRefused {
		t.Fatalf("tampered dest_node_id admitted: %v", err)
	}
}

func TestAB21_RelayToken_NoSecretInLogsErrorsOrMetrics(t *testing.T) {
	priv, pub, keyID := abSyntheticKey(0x90)
	canary := "SYNTH" + "_AB21_" + "canary_7c2e"
	c := abClaims(keyID, 0xa0)
	c.ControllerID = canary
	var machCanary [relaytoken.PublicKeySize]byte
	for i := range machCanary {
		machCanary[i] = 0xc5
	}
	c.SourceMachinePubKey = machCanary
	tok, err := c.Sign(priv)
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := tok.Bytes()
	hexWire := hex.EncodeToString(wire)
	hexTokenID := hex.EncodeToString(c.TokenID[:])
	hexMachKey := hex.EncodeToString(machCanary[:])

	id := relaytoken.Identity{
		NetworkID:           c.NetworkID,
		SourceNodeID:        c.SourceNodeID,
		SourceMachinePubKey: machCanary,
		SourceNodePubKey:    c.SourceNodePubKey,
	}
	adm := relaytoken.Admission{
		KeyID:               keyID,
		NetworkID:           c.NetworkID,
		SourceNodeID:        c.SourceNodeID,
		SourceMachinePubKey: machCanary,
		SourceNodePubKey:    c.SourceNodePubKey,
		DestNodeID:          c.DestNodeID,
		DestNodePubKey:      c.DestNodePubKey,
		IssuedAt:            c.IssuedAt,
		SessionMax:          c.SessionMax,
	}

	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	logger.Info("relay token event", "token", tok, "claims", c, "identity", id, "admission", adm)

	v := NewVerifierWithState(t, abState(1, keyID, pub))
	_, parseErr := relaytoken.Parse([]byte(canary))
	_, encodeErr := relaytoken.Claims{ControllerID: canary}.Encode()
	// Verify refused AdmitWithProof returns exact ErrRefused with no canary bytes.
	_, admitErr := abAdmit(v, wire, time.Unix(abIssuedAt+10, 0))
	if admitErr != relaytoken.ErrRefused {
		t.Fatalf("expected ErrRefused for mismatched controller_id canary, got %v", admitErr)
	}
	stateErr := v.SetState(relaytoken.State{Revision: 0, RelayID: canary, ControllerID: canary})

	checks := []string{
		tok.String(),
		tok.GoString(),
		fmt.Sprintf("%v", tok),
		fmt.Sprintf("%+v", tok),
		fmt.Sprintf("%#v", tok),
		fmt.Sprintf("%x", tok),
		fmt.Sprintf("%v", c),
		fmt.Sprintf("%v", id),
		fmt.Sprintf("%v", adm),
		buf.String(),
		errString(parseErr),
		errString(encodeErr),
		errString(admitErr),
		errString(stateErr),
	}
	for _, out := range checks {
		if strings.Contains(out, canary) || strings.Contains(out, hexWire) || strings.Contains(out, hexTokenID) || strings.Contains(out, hexMachKey) {
			t.Fatalf("AB-21 leak detected in %q", out)
		}
	}

	// Oversized input containing canary must not leak into error.
	huge := make([]byte, relaytoken.MaxWireBytes+32)
	binary.BigEndian.PutUint16(huge[:2], uint16(len(huge)))
	copy(huge[2:], canary)
	_, hugeErr := relaytoken.Parse(huge)
	if hugeErr != relaytoken.ErrMalformed || strings.Contains(hugeErr.Error(), canary) {
		t.Fatalf("AB-21 leak or wrong error on oversized input: %v", hugeErr)
	}
}

func NewVerifierWithState(t *testing.T, st relaytoken.State) *relaytoken.Verifier {
	t.Helper()
	v := relaytoken.NewVerifier()
	if err := v.SetState(st); err != nil {
		t.Fatalf("SetState: %v", err)
	}
	return v
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
