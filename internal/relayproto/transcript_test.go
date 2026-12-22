package relayproto

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

func seqBytes(start byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = start + byte(i)
	}
	return out
}

func TestChallengeTranscript_GoldenVector(t *testing.T) {
	var nonce [NonceSize]byte
	copy(nonce[:], seqBytes(0x00, NonceSize))

	expectedHex := strings.Join([]string{
		// domain: "zedhub.relay.v1/relay-challenge/v1" (34 bytes)
		"7a65646875622e72656c61792e76312f72656c61792d6368616c6c656e67652f7631",
		// controller_id_len: 15 (u16be)
		"000f",
		// controller_id: "controller.test"
		"636f6e74726f6c6c65722e74657374",
		// relay_id_len: 36 (u16be)
		"0024",
		// relay_id: "55555555-5555-4555-8555-555555555555"
		"35353535353535352d353535352d343535352d383535352d353535353535353535353535",
		// nonce: 0x00..0x1f (32 bytes)
		"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
		// selected_major: 1 (u32be)
		"00000001",
		// selected_minor: 0 (u32be)
		"00000000",
	}, "")
	expected, err := hex.DecodeString(expectedHex)
	if err != nil {
		t.Fatal(err)
	}
	if len(expected) != 129 {
		t.Fatalf("expected golden len = %d, want 129", len(expected))
	}

	params := ChallengeTranscriptParams{
		ControllerID:  testControllerID,
		RelayID:       testRelayID,
		Nonce:         nonce,
		SelectedMajor: 1,
		SelectedMinor: 0,
	}
	got, err := BuildChallengeTranscript(params)
	if err != nil {
		t.Fatalf("BuildChallengeTranscript: %v", err)
	}
	if !bytes.Equal(got, expected) {
		t.Fatalf("golden vector mismatch:\ngot:  %x\nwant: %x", got, expected)
	}

	// Verify exact field offsets.
	if string(got[0:34]) != ChallengeTranscriptDomain {
		t.Fatalf("domain offset mismatch: %q", got[0:34])
	}
	if binary.BigEndian.Uint16(got[34:36]) != 15 || string(got[36:51]) != testControllerID {
		t.Fatal("controller_id offset mismatch")
	}
	if binary.BigEndian.Uint16(got[51:53]) != 36 || string(got[53:89]) != testRelayID {
		t.Fatal("relay_id offset mismatch")
	}
	if !bytes.Equal(got[89:121], nonce[:]) {
		t.Fatal("nonce offset mismatch")
	}
	if binary.BigEndian.Uint32(got[121:125]) != 1 || binary.BigEndian.Uint32(got[125:129]) != 0 {
		t.Fatal("version offset mismatch")
	}

	parsed, err := ParseChallengeTranscript(got)
	if err != nil {
		t.Fatalf("ParseChallengeTranscript: %v", err)
	}
	if parsed != params {
		t.Fatalf("round-trip mismatch: got %+v want %+v", parsed, params)
	}

	// Boundary sizes: C=1 (min 115 bytes) and C=255 (max 369 bytes).
	minP := params
	minP.ControllerID = "a"
	minRaw, err := BuildChallengeTranscript(minP)
	if err != nil || len(minRaw) != MinChallengeTranscriptBytes {
		t.Fatalf("min transcript len=%d err=%v, want %d", len(minRaw), err, MinChallengeTranscriptBytes)
	}
	maxP := params
	maxP.ControllerID = strings.Repeat("a", MaxControllerIDBytes)
	maxRaw, err := BuildChallengeTranscript(maxP)
	if err != nil || len(maxRaw) != MaxChallengeTranscriptBytes {
		t.Fatalf("max transcript len=%d err=%v, want %d", len(maxRaw), err, MaxChallengeTranscriptBytes)
	}
}

func TestChallengeTranscript_SignVerifyAndCrossDomainRejection(t *testing.T) {
	pub, _, priv := syntheticPubKey(0x21)
	otherPub, _, _ := syntheticPubKey(0x42)
	var nonce [NonceSize]byte
	copy(nonce[:], seqBytes(0x10, NonceSize))

	relayParams := ChallengeTranscriptParams{
		ControllerID:  testControllerID,
		RelayID:       testRelayID,
		Nonce:         nonce,
		SelectedMajor: 1,
		SelectedMinor: 0,
	}
	sig, err := SignChallenge(priv, relayParams)
	if err != nil {
		t.Fatalf("SignChallenge: %v", err)
	}
	if err := VerifyChallenge(pub, relayParams, sig); err != nil {
		t.Fatalf("VerifyChallenge valid failed: %v", err)
	}

	// Wrong key, flipped bit, changed fields must fail.
	if err := VerifyChallenge(otherPub, relayParams, sig); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("wrong key err=%v, want ErrInvalidSignature", err)
	}
	badSig := sig
	badSig[0] ^= 0x01
	if err := VerifyChallenge(pub, relayParams, badSig); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("flipped bit err=%v, want ErrInvalidSignature", err)
	}
	if err := VerifyChallenge([PublicKeySize]byte{}, relayParams, sig); !errors.Is(err, ErrInvalidField) {
		t.Fatalf("zero pubkey err=%v, want ErrInvalidField", err)
	}

	// Cross-domain: node challenge signature must NEVER verify as relay challenge, and reverse.
	nodeTranscript, err := controlproto.BuildChallengeTranscript(controlproto.ChallengeTranscriptParams{
		Nonce:         nonce,
		MachinePubKey: pub,
		ControllerID:  testControllerID,
		NetworkID:     testNetworkID,
		NodeID:        testRelayID,
		Operation:     controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
		SelectedMajor: 1,
		SelectedMinor: 0,
	})
	if err != nil {
		t.Fatalf("BuildChallengeTranscript(node): %v", err)
	}
	var nodeSig [SignatureSize]byte
	copy(nodeSig[:], ed25519.Sign(priv, nodeTranscript))
	if err := VerifyChallenge(pub, relayParams, nodeSig); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("node challenge signature verified as relay proof: %v", err)
	}
	if ed25519.Verify(pub[:], nodeTranscript, sig[:]) {
		t.Fatal("relay challenge signature verified as node challenge proof")
	}
}

func TestChallengeTranscript_NegativeBoundaries(t *testing.T) {
	var nonce [NonceSize]byte
	valid := ChallengeTranscriptParams{
		ControllerID:  testControllerID,
		RelayID:       testRelayID,
		Nonce:         nonce,
		SelectedMajor: 1,
		SelectedMinor: 0,
	}
	raw, err := BuildChallengeTranscript(valid)
	if err != nil {
		t.Fatal(err)
	}

	for cut := 0; cut < len(raw); cut++ {
		if _, err := ParseChallengeTranscript(raw[:cut]); err == nil {
			t.Fatalf("accepted truncated transcript at %d/%d", cut, len(raw))
		}
	}
	if _, err := ParseChallengeTranscript(append(bytes.Clone(raw), 0)); err == nil {
		t.Fatal("accepted trailing byte")
	}
	badDomain := bytes.Clone(raw)
	badDomain[0] = 'X'
	if _, err := ParseChallengeTranscript(badDomain); err == nil {
		t.Fatal("accepted wrong domain")
	}
	badEndian := bytes.Clone(raw)
	binary.LittleEndian.PutUint16(badEndian[34:36], uint16(len(testControllerID)))
	if _, err := ParseChallengeTranscript(badEndian); err == nil {
		t.Fatal("accepted little-endian length")
	}
	if _, err := ParseChallengeTranscript(make([]byte, MaxChallengeTranscriptBytes+1)); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("oversize transcript err=%v, want ErrMessageTooLarge", err)
	}

	for _, tc := range []struct {
		name string
		p    ChallengeTranscriptParams
	}{
		{"empty controller", ChallengeTranscriptParams{ControllerID: "", RelayID: testRelayID, SelectedMajor: 1}},
		{"long controller", ChallengeTranscriptParams{ControllerID: strings.Repeat("c", MaxControllerIDBytes+1), RelayID: testRelayID, SelectedMajor: 1}},
		{"control char controller", ChallengeTranscriptParams{ControllerID: "ctrl\x00test", RelayID: testRelayID, SelectedMajor: 1}},
		{"bad relay uuid", ChallengeTranscriptParams{ControllerID: testControllerID, RelayID: "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA", SelectedMajor: 1}},
		{"wrong major", ChallengeTranscriptParams{ControllerID: testControllerID, RelayID: testRelayID, SelectedMajor: 2}},
		{"wrong minor", ChallengeTranscriptParams{ControllerID: testControllerID, RelayID: testRelayID, SelectedMajor: 1, SelectedMinor: 1}},
	} {
		if _, err := BuildChallengeTranscript(tc.p); err == nil {
			t.Fatalf("%s: expected error, got nil", tc.name)
		}
	}
}

func FuzzParseChallengeTranscript(f *testing.F) {
	var nonce [NonceSize]byte
	raw, err := BuildChallengeTranscript(ChallengeTranscriptParams{
		ControllerID:  testControllerID,
		RelayID:       testRelayID,
		Nonce:         nonce,
		SelectedMajor: 1,
		SelectedMinor: 0,
	})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(raw)
	f.Add([]byte{})
	f.Add([]byte(ChallengeTranscriptDomain))
	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, err := ParseChallengeTranscript(data)
		if err != nil {
			return
		}
		rebuilt, err := BuildChallengeTranscript(parsed)
		if err != nil {
			t.Fatalf("rebuilt failed: %v", err)
		}
		if !bytes.Equal(rebuilt, data) {
			t.Fatal("round-trip mismatch")
		}
	})
}
