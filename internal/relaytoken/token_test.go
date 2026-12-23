package relaytoken

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testControllerID = "controller.test"
	testRelayID      = "55555555-5555-4555-8555-555555555555"
	testNetworkID    = "11111111-1111-4111-8111-111111111111"
	testOtherNetID   = "44444444-4444-4444-8444-444444444444"
	testSourceID     = "22222222-2222-4222-8222-222222222222"
	testDestID       = "33333333-3333-4333-8333-333333333333"
	testIssuedAt     = int64(1770000000)
	testExpiresAt    = int64(1770000300)
	testSessionMax   = int64(1770086400)
)

func syntheticKeyPair(start byte) (ed25519.PrivateKey, [PublicKeySize]byte, [KeyIDSize]byte) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = start + byte(i)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	var pub [PublicKeySize]byte
	copy(pub[:], priv[ed25519.SeedSize:])
	return priv, pub, KeyID(pub)
}

func fill32(b byte) [32]byte {
	var out [32]byte
	for i := range out {
		out[i] = b
	}
	return out
}

func baseClaims(keyID [KeyIDSize]byte, tokenIDByte byte) Claims {
	var tid [TokenIDSize]byte
	for i := range tid {
		tid[i] = tokenIDByte + byte(i)
	}
	return Claims{
		Version:             Version,
		KeyID:               keyID,
		TokenID:             tid,
		ControllerID:        testControllerID,
		RelayID:             testRelayID,
		NetworkID:           testNetworkID,
		SourceNodeID:        testSourceID,
		SourceMachinePubKey: fill32(0x03),
		SourceNodePubKey:    fill32(0x01),
		DestNodeID:          testDestID,
		DestNodePubKey:      fill32(0x02),
		TransportScope:      TransportScopeTCPTLS,
		IssuedAt:            testIssuedAt,
		NotBefore:           testIssuedAt,
		ExpiresAt:           testExpiresAt,
		SessionMax:          testSessionMax,
	}
}

func acceptProof(Claims) error { return nil }

func admitForTest(v *Verifier, wire []byte, now time.Time) (Admission, error) {
	return v.AdmitWithProof(wire, now, acceptProof)
}

func baseState(rev uint64, keyID [KeyIDSize]byte, pub [PublicKeySize]byte) State {
	return State{
		Revision:     rev,
		RelayID:      testRelayID,
		ControllerID: testControllerID,
		Keys: []VerificationKey{
			{KeyID: keyID, PublicKey: pub},
		},
	}
}

func TestRelayToken_GoldenVectors(t *testing.T) {
	// Spec 13.2 Vector 1 field table computed independently byte by byte.
	type field struct {
		name   string
		offset int
		hexVal string
	}
	vector1Fields := []field{
		{"domain", 0, "7a65646875622e72656c61792e76312f72656c61792d746f6b656e2f7631"},
		{"version", 30, "01"},
		{"key_id", 31, "0102030405060708"},
		{"token_id", 39, "101112131415161718191a1b1c1d1e1f"},
		{"controller_id_len", 55, "000f"},
		{"controller_id", 57, "636f6e74726f6c6c65722e74657374"},
		{"relay_id_len", 72, "0024"},
		{"relay_id", 74, "35353535353535352d353535352d343535352d383535352d353535353535353535353535"},
		{"network_id_len", 110, "0024"},
		{"network_id", 112, "31313131313131312d313131312d343131312d383131312d313131313131313131313131"},
		{"source_node_id_len", 148, "0024"},
		{"source_node_id", 150, "32323232323232322d323232322d343232322d383232322d323232323232323232323232"},
		{"source_machine_pubkey", 186, "0303030303030303030303030303030303030303030303030303030303030303"},
		{"source_node_pubkey", 218, "0101010101010101010101010101010101010101010101010101010101010101"},
		{"dest_node_id_len", 250, "0024"},
		{"dest_node_id", 252, "33333333333333332d333333332d343333332d383333332d333333333333333333333333"},
		{"dest_node_pubkey", 288, "0202020202020202020202020202020202020202020202020202020202020202"},
		{"transport_scope", 320, "01"},
		{"issued_at_unix_s", 321, "0000000069800e80"},
		{"not_before_unix_s", 329, "0000000069800e80"},
		{"expires_at_unix_s", 337, "0000000069800fac"},
		{"session_max_unix_s", 345, "0000000069816000"},
	}

	var specBytes []byte
	for _, f := range vector1Fields {
		if len(specBytes) != f.offset {
			t.Fatalf("spec offset mismatch for %s: got %d, want %d", f.name, len(specBytes), f.offset)
		}
		b, err := hex.DecodeString(f.hexVal)
		if err != nil {
			t.Fatalf("decode %s: %v", f.name, err)
		}
		specBytes = append(specBytes, b...)
	}
	if len(specBytes) != 353 {
		t.Fatalf("Vector 1 payload len = %d, want 353", len(specBytes))
	}

	// Independently assemble Vector 1 bytes from typed field values.
	var built []byte
	built = append(built, "zedhub.relay.v1/relay-token/v1"...)
	built = append(built, 1)
	built = append(built, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08)
	for b := byte(0x10); b <= 0x1f; b++ {
		built = append(built, b)
	}
	built = binary.BigEndian.AppendUint16(built, uint16(len(testControllerID)))
	built = append(built, testControllerID...)
	built = binary.BigEndian.AppendUint16(built, 36)
	built = append(built, testRelayID...)
	built = binary.BigEndian.AppendUint16(built, 36)
	built = append(built, testNetworkID...)
	built = binary.BigEndian.AppendUint16(built, 36)
	built = append(built, testSourceID...)
	for i := 0; i < 32; i++ {
		built = append(built, 0x03)
	}
	for i := 0; i < 32; i++ {
		built = append(built, 0x01)
	}
	built = binary.BigEndian.AppendUint16(built, 36)
	built = append(built, testDestID...)
	for i := 0; i < 32; i++ {
		built = append(built, 0x02)
	}
	built = append(built, 0x01)
	built = binary.BigEndian.AppendUint64(built, uint64(testIssuedAt))
	built = binary.BigEndian.AppendUint64(built, uint64(testIssuedAt))
	built = binary.BigEndian.AppendUint64(built, uint64(testExpiresAt))
	built = binary.BigEndian.AppendUint64(built, uint64(testSessionMax))
	if !bytes.Equal(built, specBytes) {
		t.Fatalf("computed Vector 1 bytes differ from spec table:\ngot:  %x\nwant: %x", built, specBytes)
	}

	c1 := baseClaims([KeyIDSize]byte{1, 2, 3, 4, 5, 6, 7, 8}, 0x10)
	got1, err := c1.Encode()
	if err != nil {
		t.Fatalf("Vector 1 Encode: %v", err)
	}
	if !bytes.Equal(got1, specBytes) {
		t.Fatalf("Vector 1 Encode mismatch:\ngot:  %x\nwant: %x", got1, specBytes)
	}
	// Wire prefix for Vector 1 is 0x0161 (353).
	priv, pub, keyID := syntheticKeyPair(0x01)
	sig1 := ed25519.Sign(priv, got1)
	wire1 := make([]byte, 0, 2+len(got1)+SignatureSize)
	wire1 = binary.BigEndian.AppendUint16(wire1, uint16(len(got1)))
	wire1 = append(wire1, got1...)
	wire1 = append(wire1, sig1...)
	if len(wire1) != 419 || wire1[0] != 0x01 || wire1[1] != 0x61 {
		t.Fatalf("Vector 1 wire header/len = %d / %02x%02x, want 419 / 0161", len(wire1), wire1[0], wire1[1])
	}
	if !ed25519.Verify(ed25519.PublicKey(pub[:]), got1, sig1) {
		t.Fatalf("Vector 1 signature failed verification")
	}

	// Vector 2: session_max == expires_at (1770000300 = 0x0000000069800fac).
	c2 := c1
	c2.SessionMax = testExpiresAt
	got2, err := c2.Encode()
	if err != nil {
		t.Fatalf("Vector 2 Encode: %v", err)
	}
	want2 := append([]byte(nil), specBytes...)
	wantV2Tail, err := hex.DecodeString("0000000069800fac")
	if err != nil {
		t.Fatal(err)
	}
	copy(want2[345:353], wantV2Tail)
	if !bytes.Equal(got2, want2) || len(got2) != 353 {
		t.Fatalf("Vector 2 mismatch")
	}

	// Vector 3: boundary controller_id lengths 1 and 255.
	cMin := baseClaims(keyID, 0x20)
	cMin.ControllerID = "a"
	tokMin, err := cMin.Sign(priv)
	if err != nil {
		t.Fatalf("Vector 3 min Sign: %v", err)
	}
	rawMin, ok := tokMin.Bytes()
	if !ok || len(rawMin) != 405 || rawMin[0] != 0x01 || rawMin[1] != 0x53 {
		t.Fatalf("Vector 3 min wire len/prefix mismatch: len=%d prefix=%02x%02x", len(rawMin), rawMin[0], rawMin[1])
	}

	cMax := baseClaims(keyID, 0x30)
	cMax.ControllerID = strings.Repeat("a", 255)
	tokMax, err := cMax.Sign(priv)
	if err != nil {
		t.Fatalf("Vector 3 max Sign: %v", err)
	}
	rawMax, ok := tokMax.Bytes()
	if !ok || len(rawMax) != 659 || rawMax[0] != 0x02 || rawMax[1] != 0x51 {
		t.Fatalf("Vector 3 max wire len/prefix mismatch: len=%d prefix=%02x%02x", len(rawMax), rawMax[0], rawMax[1])
	}

	// Derive expected deterministic Ed25519 signatures directly via independent
	// RFC 8032 signing over the independently built payloads (ADR-176).
	wantVec1Sig := ed25519.Sign(priv, built)
	if !bytes.Equal(sig1, wantVec1Sig) {
		t.Fatalf("Vector 1 signature mismatch")
	}
	wantVec3MinPayload, err := cMin.Encode()
	if err != nil {
		t.Fatal(err)
	}
	wantVec3MinSig := ed25519.Sign(priv, wantVec3MinPayload)
	if !bytes.Equal(rawMin[len(rawMin)-SignatureSize:], wantVec3MinSig) {
		t.Fatalf("Vector 3 min signature mismatch")
	}
	wantVec3MaxPayload, err := cMax.Encode()
	if err != nil {
		t.Fatal(err)
	}
	wantVec3MaxSig := ed25519.Sign(priv, wantVec3MaxPayload)
	if !bytes.Equal(rawMax[len(rawMax)-SignatureSize:], wantVec3MaxSig) {
		t.Fatalf("Vector 3 max signature mismatch")
	}
	// Independently verify all three wire signatures against the synthetic public key.
	for name, w := range map[string][]byte{"vec1": wire1, "vec3_min": rawMin, "vec3_max": rawMax} {
		pLen := int(binary.BigEndian.Uint16(w[:2]))
		if !ed25519.Verify(ed25519.PublicKey(pub[:]), w[2:2+pLen], w[2+pLen:]) {
			t.Fatalf("%s Ed25519 verify failed", name)
		}
	}
}

func TestRelayToken_EncodeDecodeRoundTrip(t *testing.T) {
	priv, _, keyID := syntheticKeyPair(0x11)
	cases := []struct {
		name   string
		modify func(*Claims)
	}{
		{"standard", func(*Claims) {}},
		{"min_controller_id", func(c *Claims) { c.ControllerID = "x" }},
		{"max_controller_id", func(c *Claims) { c.ControllerID = strings.Repeat("z", MaxControllerIDBytes) }},
		{"delayed_nbf", func(c *Claims) { c.NotBefore = c.IssuedAt + 60 }},
		{"session_max_eq_exp", func(c *Claims) { c.SessionMax = c.ExpiresAt }},
		{"session_max_24h", func(c *Claims) { c.SessionMax = c.IssuedAt + MaxSessionSeconds }},
		{"max_ttl_300s", func(c *Claims) { c.ExpiresAt = c.IssuedAt + MaxTokenTTLSeconds }},
		{"zero_key_id_autofilled", func(c *Claims) { c.KeyID = [KeyIDSize]byte{} }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := baseClaims(keyID, 0x40)
			tc.modify(&c)
			tok, err := c.Sign(priv)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			wire, ok := tok.Bytes()
			if !ok {
				t.Fatalf("Token.Bytes returned false")
			}
			parsed, err := Parse(wire)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			want := c
			if want.KeyID == ([KeyIDSize]byte{}) {
				want.KeyID = keyID
			}
			if parsed.Claims != want {
				t.Fatalf("round-trip claims mismatch")
			}
			reencoded, err := parsed.Claims.Encode()
			if err != nil {
				t.Fatalf("re-encode: %v", err)
			}
			if !bytes.Equal(reencoded, parsed.Payload) {
				t.Fatalf("re-encoded payload mismatch")
			}
		})
	}
}

func TestRelayToken_NegativeBoundaries(t *testing.T) {
	priv, _, keyID := syntheticKeyPair(0x21)
	validClaims := baseClaims(keyID, 0x50)
	tok, err := validClaims.Sign(priv)
	if err != nil {
		t.Fatal(err)
	}
	validWire, _ := tok.Bytes()

	// Truncation at every byte offset.
	for i := 0; i < len(validWire); i++ {
		if _, err := Parse(validWire[:i]); !errors.Is(err, ErrMalformed) {
			t.Fatalf("truncation at %d: got err=%v, want ErrMalformed", i, err)
		}
	}
	// Trailing byte.
	withTrailing := append(append([]byte(nil), validWire...), 0x00)
	if _, err := Parse(withTrailing); !errors.Is(err, ErrMalformed) {
		t.Fatalf("trailing byte: got err=%v, want ErrMalformed", err)
	}
	// Oversized input.
	oversized := make([]byte, MaxWireBytes+1)
	if _, err := Parse(oversized); !errors.Is(err, ErrMalformed) {
		t.Fatalf("oversized: got err=%v, want ErrMalformed", err)
	}
	// Little-endian wire payload length prefix.
	leWire := append([]byte(nil), validWire...)
	binary.LittleEndian.PutUint16(leWire[:2], uint16(len(validWire)-2-SignatureSize))
	if _, err := Parse(leWire); !errors.Is(err, ErrMalformed) {
		t.Fatalf("little-endian wire len: got err=%v, want ErrMalformed", err)
	}
	// Wrong domain.
	badDomain := append([]byte(nil), validWire...)
	badDomain[2] ^= 0x01
	if _, err := Parse(badDomain); !errors.Is(err, ErrMalformed) {
		t.Fatalf("bad domain: got err=%v, want ErrMalformed", err)
	}
	// Little-endian controller_id_len (offset 2 + 55 = 57).
	leCtrl := append([]byte(nil), validWire...)
	binary.LittleEndian.PutUint16(leCtrl[57:59], uint16(len(testControllerID)))
	if _, err := Parse(leCtrl); !errors.Is(err, ErrMalformed) {
		t.Fatalf("little-endian controller_id_len: got err=%v, want ErrMalformed", err)
	}
	// Little-endian relay_id_len (offset 2 + 72 = 74).
	leRelay := append([]byte(nil), validWire...)
	binary.LittleEndian.PutUint16(leRelay[74:76], 36)
	if _, err := Parse(leRelay); !errors.Is(err, ErrMalformed) {
		t.Fatalf("little-endian relay_id_len: got err=%v, want ErrMalformed", err)
	}

	// Claim-level boundary rejections for both Encode and Parse.
	badClaims := []struct {
		name   string
		modify func(*Claims)
	}{
		{"version_0", func(c *Claims) { c.Version = 0 }},
		{"version_2", func(c *Claims) { c.Version = 2 }},
		{"version_255", func(c *Claims) { c.Version = 255 }},
		{"controller_id_empty", func(c *Claims) { c.ControllerID = "" }},
		{"controller_id_256", func(c *Claims) { c.ControllerID = strings.Repeat("a", 256) }},
		{"controller_id_bad_utf8", func(c *Claims) { c.ControllerID = string([]byte{0xff, 0xfe}) }},
		{"controller_id_nul", func(c *Claims) { c.ControllerID = "ctrl\x00test" }},
		{"controller_id_newline", func(c *Claims) { c.ControllerID = "ctrl\ntest" }},
		{"controller_id_del", func(c *Claims) { c.ControllerID = "ctrl\x7ftest" }},
		{"relay_id_upper", func(c *Claims) { c.RelayID = "55555555-5555-4555-8555-55555555555A" }},
		{"relay_id_no_hyphens", func(c *Claims) { c.RelayID = strings.ReplaceAll(testRelayID, "-", "") }},
		{"network_id_upper", func(c *Claims) { c.NetworkID = "11111111-1111-4111-8111-11111111111A" }},
		{"source_id_upper", func(c *Claims) { c.SourceNodeID = "22222222-2222-4222-8222-22222222222A" }},
		{"dest_id_upper", func(c *Claims) { c.DestNodeID = "33333333-3333-4333-8333-33333333333A" }},
		{"dest_id_invalid", func(c *Claims) { c.DestNodeID = "not-a-uuid" }},
		{"src_eq_dst", func(c *Claims) { c.DestNodeID = c.SourceNodeID }},
		{"zero_source_machine_pubkey", func(c *Claims) { c.SourceMachinePubKey = [PublicKeySize]byte{} }},
		{"scope_0", func(c *Claims) { c.TransportScope = 0 }},
		{"scope_2", func(c *Claims) { c.TransportScope = 2 }},
		{"scope_3", func(c *Claims) { c.TransportScope = 3 }},
		{"scope_4", func(c *Claims) { c.TransportScope = 4 }},
		{"scope_255", func(c *Claims) { c.TransportScope = 255 }},
		{"issued_at_0", func(c *Claims) { c.IssuedAt = 0 }},
		{"issued_at_neg", func(c *Claims) { c.IssuedAt = -1 }},
		{"issued_at_min", func(c *Claims) { c.IssuedAt = math.MinInt64 }},
		{"nbf_before_iat", func(c *Claims) { c.NotBefore = c.IssuedAt - 1 }},
		{"exp_eq_nbf", func(c *Claims) { c.ExpiresAt = c.NotBefore }},
		{"exp_before_nbf", func(c *Claims) { c.ExpiresAt = c.NotBefore - 1 }},
		{"exp_gt_300", func(c *Claims) { c.ExpiresAt = c.IssuedAt + 301 }},
		{"session_max_lt_exp", func(c *Claims) { c.SessionMax = c.ExpiresAt - 1 }},
		{"session_max_gt_86400", func(c *Claims) { c.SessionMax = c.IssuedAt + 86401 }},
	}

	for _, tc := range badClaims {
		t.Run(tc.name, func(t *testing.T) {
			c := baseClaims(keyID, 0x51)
			tc.modify(&c)
			if _, err := c.Encode(); err != ErrMalformed {
				t.Fatalf("Encode: got err=%v, want exact ErrMalformed", err)
			}
			// Build raw wire bypassing validation so Parse sees every invalid field.
			rawPayload := encodePayload(c)
			rawWire := make([]byte, 0, 2+len(rawPayload)+SignatureSize)
			rawWire = binary.BigEndian.AppendUint16(rawWire, uint16(len(rawPayload)))
			rawWire = append(rawWire, rawPayload...)
			rawWire = append(rawWire, make([]byte, SignatureSize)...)
			if _, err := Parse(rawWire); err != ErrMalformed {
				t.Fatalf("Parse: got err=%v, want exact ErrMalformed", err)
			}
		})
	}
}

func TestRelayToken_VerifySignatureAndKeyID(t *testing.T) {
	priv1, pub1, keyID1 := syntheticKeyPair(0x31)
	priv2, _, keyID2 := syntheticKeyPair(0x51)
	if keyID1 == keyID2 {
		t.Fatalf("distinct synthetic keys collided on key_id")
	}

	// Independently verify KeyID formula (section 13.1, OD-05).
	h := sha256.New()
	_, _ = h.Write([]byte("zedhub.relay.v1/key-id/v1"))
	_, _ = h.Write(pub1[:])
	var wantID [KeyIDSize]byte
	copy(wantID[:], h.Sum(nil)[:KeyIDSize])
	if keyID1 != wantID {
		t.Fatalf("KeyID mismatch")
	}

	// Sign rejects wrong private key length and mismatched non-zero KeyID.
	c := baseClaims(keyID1, 0x60)
	if _, err := c.Sign(priv1[:10]); err != ErrMalformed {
		t.Fatalf("Sign short key: got %v, want ErrMalformed", err)
	}
	cBadID := c
	cBadID.KeyID = keyID2
	if _, err := cBadID.Sign(priv1); err != ErrMalformed {
		t.Fatalf("Sign mismatched key_id: got %v, want ErrMalformed", err)
	}

	tok, err := c.Sign(priv1)
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := tok.Bytes()
	now := time.Unix(testIssuedAt+10, 0)

	cache := NewReplayCache()
	v := NewVerifier(WithReplayCache(cache))
	if err := v.SetState(baseState(1, keyID1, pub1)); err != nil {
		t.Fatal(err)
	}

	// Flip every single bit in payload and signature; none may pass or consume replay slot.
	for i := 2; i < len(wire); i++ {
		for bit := 0; bit < 8; bit++ {
			mut := append([]byte(nil), wire...)
			mut[i] ^= 1 << bit
			if _, err := admitForTest(v, mut, now); err == nil {
				t.Fatalf("mutated wire accepted at byte %d bit %d", i, bit)
			}
		}
	}
	if cache.Len() != 0 {
		t.Fatalf("failed mutations polluted replay cache: len=%d", cache.Len())
	}

	// Ed25519ph (pre-hashed) signature must be rejected.
	payload := wire[2 : len(wire)-SignatureSize]
	digest := sha512.Sum512(payload)
	phSig, err := priv1.Sign(nil, digest[:], &ed25519.Options{Hash: crypto.SHA512})
	if err != nil {
		t.Fatal(err)
	}
	phWire := append([]byte(nil), wire...)
	copy(phWire[len(phWire)-SignatureSize:], phSig)
	if _, err := admitForTest(v, phWire, now); err != ErrRefused {
		t.Fatalf("Ed25519ph accepted: err=%v", err)
	}

	// Ed25519ctx signature must be rejected.
	ctxSig, err := priv1.Sign(nil, payload, &ed25519.Options{Context: "zedhub-ctx"})
	if err != nil {
		t.Fatal(err)
	}
	ctxWire := append([]byte(nil), wire...)
	copy(ctxWire[len(ctxWire)-SignatureSize:], ctxSig)
	if _, err := admitForTest(v, ctxWire, now); err != ErrRefused {
		t.Fatalf("Ed25519ctx accepted: err=%v", err)
	}

	// Unknown key_id rejected.
	cUnknown := baseClaims(keyID2, 0x61)
	tokUnknown, err := cUnknown.Sign(priv2)
	if err != nil {
		t.Fatal(err)
	}
	wireUnknown, _ := tokUnknown.Bytes()
	if _, err := admitForTest(v, wireUnknown, now); err != ErrRefused {
		t.Fatalf("unknown key_id accepted: err=%v", err)
	}

	// Valid token still admits cleanly after all rejected attempts.
	if _, err := admitForTest(v, wire, now); err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}

	// SetState rejects invalid updates without altering active state.
	invalidStates := []State{
		{Revision: 0, RelayID: testRelayID, ControllerID: testControllerID},
		{Revision: 1, RelayID: testOtherNetID, ControllerID: testControllerID},
		{Revision: 1, RelayID: testRelayID, ControllerID: "other.controller.test"},
		{Revision: 2, RelayID: "INVALID", ControllerID: testControllerID},
		{Revision: 2, RelayID: testRelayID, ControllerID: ""},
		{Revision: 2, RelayID: testRelayID, ControllerID: testControllerID, HasGlobalCutoff: true, GlobalCutoff: 0},
		{
			Revision: 2, RelayID: testRelayID, ControllerID: testControllerID,
			Keys: []VerificationKey{{KeyID: keyID2, PublicKey: pub1}},
		},
		{
			Revision: 2, RelayID: testRelayID, ControllerID: testControllerID,
			Keys: []VerificationKey{
				{KeyID: keyID1, PublicKey: pub1},
				{KeyID: keyID1, PublicKey: pub1},
			},
		},
		{
			Revision: 2, RelayID: testRelayID, ControllerID: testControllerID,
			Keys: []VerificationKey{{KeyID: keyID1, PublicKey: pub1, HasNotAfter: true, NotAfter: 0}},
		},
	}
	for i, bad := range invalidStates {
		if err := v.SetState(bad); err != ErrInvalidState {
			t.Fatalf("invalidState[%d]: got %v, want ErrInvalidState", i, err)
		}
	}
	// Regressed revision rejected.
	if err := v.SetState(baseState(2, keyID1, pub1)); err != nil {
		t.Fatal(err)
	}
	if err := v.SetState(baseState(1, keyID1, pub1)); err != ErrInvalidState {
		t.Fatalf("regressed revision: got %v, want ErrInvalidState", err)
	}
	// More than 4 keys rejected.
	fiveKeys := make([]VerificationKey, MaxVerificationKeys+1)
	for i := range fiveKeys {
		_, pk, id := syntheticKeyPair(byte(0x70 + i))
		fiveKeys[i] = VerificationKey{KeyID: id, PublicKey: pk}
	}
	if err := v.SetState(State{Revision: 3, RelayID: testRelayID, ControllerID: testControllerID, Keys: fiveKeys}); err != ErrInvalidState {
		t.Fatalf("5 keys: got %v, want ErrInvalidState", err)
	}
}

func TestRelayToken_ClockSkewAndExpiry(t *testing.T) {
	priv, pub, keyID := syntheticKeyPair(0x41)
	mono := time.Unix(1000, 0)
	v := NewVerifier(WithMonotonicClock(func() time.Time { return mono }))

	// Unset state always refuses.
	tok0, err := baseClaims(keyID, 0x01).Sign(priv)
	if err != nil {
		t.Fatal(err)
	}
	wire0, _ := tok0.Bytes()
	if _, err := admitForTest(v, wire0, time.Unix(testIssuedAt, 0)); err != ErrRefused {
		t.Fatalf("unset state: got %v, want ErrRefused", err)
	}

	if err := v.SetState(baseState(1, keyID, pub)); err != nil {
		t.Fatal(err)
	}

	makeWire := func(tid byte, modify func(*Claims)) []byte {
		c := baseClaims(keyID, tid)
		if modify != nil {
			modify(&c)
		}
		tok, err := c.Sign(priv)
		if err != nil {
			t.Fatal(err)
		}
		w, _ := tok.Bytes()
		return w
	}

	// nbf skew tolerance: nbf - 31 refused, nbf - 30 accepted.
	wNBF := makeWire(0x10, func(c *Claims) { c.NotBefore = testIssuedAt + 60 })
	if _, err := admitForTest(v, wNBF, time.Unix(testIssuedAt+29, 0)); err != ErrRefused {
		t.Fatalf("nbf-31 accepted: %v", err)
	}
	if _, err := admitForTest(v, wNBF, time.Unix(testIssuedAt+30, 0)); err != nil {
		t.Fatalf("nbf-30 refused: %v", err)
	}

	// exp skew tolerance: exp + 29 accepted, exp + 30 refused.
	if _, err := admitForTest(v, makeWire(0x11, nil), time.Unix(testExpiresAt+29, 0)); err != nil {
		t.Fatalf("exp+29 refused: %v", err)
	}
	if _, err := admitForTest(v, makeWire(0x12, nil), time.Unix(testExpiresAt+30, 0)); err != ErrRefused {
		t.Fatalf("exp+30 accepted: %v", err)
	}

	// Zero positive grace past session_max_unix_s.
	wCap := makeWire(0x13, func(c *Claims) { c.SessionMax = testExpiresAt })
	if _, err := admitForTest(v, wCap, time.Unix(testExpiresAt, 0)); err != ErrRefused {
		t.Fatalf("at session_max accepted: %v", err)
	}
	if _, err := admitForTest(v, wCap, time.Unix(testExpiresAt-1, 0)); err != nil {
		t.Fatalf("session_max-1 refused: %v", err)
	}

	// Monotonic deadline ignores wall-clock rewind.
	adm, err := admitForTest(v, makeWire(0x14, nil), time.Unix(testIssuedAt+10, 0))
	if err != nil {
		t.Fatal(err)
	}
	wantDeadline := mono.Add(time.Duration(testSessionMax-(testIssuedAt+10)) * time.Second)
	if !adm.Deadline.Equal(wantDeadline) {
		t.Fatalf("deadline mismatch: got %v, want %v", adm.Deadline, wantDeadline)
	}

	// Extreme wall times do not overflow.
	if _, err := admitForTest(v, makeWire(0x15, nil), time.Unix(math.MinInt64+1, 0)); err != ErrRefused {
		t.Fatalf("min int64 accepted: %v", err)
	}
	if _, err := admitForTest(v, makeWire(0x16, nil), time.Unix(math.MaxInt64-1, 0)); err != ErrRefused {
		t.Fatalf("max int64 accepted: %v", err)
	}

	// Verification key not_after has zero positive grace.
	if err := v.SetState(State{
		Revision:     2,
		RelayID:      testRelayID,
		ControllerID: testControllerID,
		Keys:         []VerificationKey{{KeyID: keyID, PublicKey: pub, HasNotAfter: true, NotAfter: testIssuedAt + 100}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := admitForTest(v, makeWire(0x17, nil), time.Unix(testIssuedAt+99, 0)); err != nil {
		t.Fatalf("key not_after-1 refused: %v", err)
	}
	if _, err := admitForTest(v, makeWire(0x18, nil), time.Unix(testIssuedAt+100, 0)); err != ErrRefused {
		t.Fatalf("key at not_after accepted: %v", err)
	}

	// State staleness uses monotonic clock: 5 min allowed, 5 min + 1 ns refused.
	if err := v.SetState(baseState(2, keyID, pub)); err != nil {
		t.Fatal(err)
	}
	mono = mono.Add(MaxStateAge)
	if _, err := admitForTest(v, makeWire(0x19, nil), time.Unix(testIssuedAt+10, 0)); err != nil {
		t.Fatalf("state age == MaxStateAge refused: %v", err)
	}
	mono = mono.Add(time.Nanosecond)
	if _, err := admitForTest(v, makeWire(0x1a, nil), time.Unix(testIssuedAt+10, 0)); err != ErrRefused {
		t.Fatalf("state age > MaxStateAge accepted: %v", err)
	}
	// Equal revision refreshes monotonic fetch time.
	if err := v.SetState(baseState(2, keyID, pub)); err != nil {
		t.Fatal(err)
	}
	if _, err := admitForTest(v, makeWire(0x1b, nil), time.Unix(testIssuedAt+10, 0)); err != nil {
		t.Fatalf("refreshed equal revision refused: %v", err)
	}
}

func TestRelayToken_SingleUseReplay(t *testing.T) {
	priv, pub, keyID := syntheticKeyPair(0x61)
	cache := NewReplayCache()
	v := NewVerifier(WithReplayCache(cache))
	if err := v.SetState(baseState(1, keyID, pub)); err != nil {
		t.Fatal(err)
	}

	c := baseClaims(keyID, 0x01)
	tok, err := c.Sign(priv)
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := tok.Bytes()
	now := time.Unix(testIssuedAt+10, 0)

	// Concurrent presentations admit strictly one.
	const workers = 32
	var admitted atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			<-start
			if _, err := admitForTest(v, wire, now); err == nil {
				admitted.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if admitted.Load() != 1 {
		t.Fatalf("concurrent replay admitted %d, want 1", admitted.Load())
	}

	// Fill remaining cache capacity with unexpired entries.
	fillNow := testIssuedAt + 10
	retain := testExpiresAt + MaxClockSkewSeconds
	for i := 1; i < MaxReplayCacheEntries; i++ {
		var id [TokenIDSize]byte
		binary.BigEndian.PutUint64(id[:8], uint64(i))
		id[15] = 0xaa
		cache.mu.Lock()
		err := cache.checkAndInsertLocked(id, retain, fillNow)
		cache.mu.Unlock()
		if err != nil {
			t.Fatalf("fill at %d: %v", i, err)
		}
	}
	if cache.Len() != MaxReplayCacheEntries {
		t.Fatalf("cache len = %d, want %d", cache.Len(), MaxReplayCacheEntries)
	}

	// Full cache with unexpired entries must refuse new valid token and evict nothing.
	cNew := baseClaims(keyID, 0x99)
	tokNew, err := cNew.Sign(priv)
	if err != nil {
		t.Fatal(err)
	}
	wireNew, _ := tokNew.Bytes()
	if _, err := admitForTest(v, wireNew, now); err != ErrRefused {
		t.Fatalf("full cache accepted new token: err=%v", err)
	}
	if cache.Len() != MaxReplayCacheEntries {
		t.Fatalf("full cache evicted live entry: len=%d", cache.Len())
	}

	// Once entries expire, bounded pruning drops at most replayPrunePerCall per call.
	var freshID [TokenIDSize]byte
	freshID[0] = 0xff
	cache.mu.Lock()
	err = cache.checkAndInsertLocked(freshID, retain+500, retain)
	cache.mu.Unlock()
	if err != nil {
		t.Fatalf("insert after expiry failed: %v", err)
	}
	wantLen := MaxReplayCacheEntries - replayPrunePerCall + 1
	if cache.Len() != wantLen {
		t.Fatalf("bounded prune len = %d, want %d", cache.Len(), wantLen)
	}
}

func TestRelayToken_RevocationList(t *testing.T) {
	priv, pub, keyID := syntheticKeyPair(0x71)
	v := NewVerifier()
	if err := v.SetState(baseState(1, keyID, pub)); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(testIssuedAt+10, 0)

	makeWire := func(tid byte, iat int64) []byte {
		c := baseClaims(keyID, tid)
		c.IssuedAt = iat
		c.NotBefore = iat
		c.ExpiresAt = iat + MaxTokenTTLSeconds
		c.SessionMax = iat + MaxSessionSeconds
		tok, err := c.Sign(priv)
		if err != nil {
			t.Fatal(err)
		}
		w, _ := tok.Bytes()
		return w
	}

	adm, err := admitForTest(v, makeWire(0x01, testIssuedAt), now)
	if err != nil {
		t.Fatal(err)
	}
	if v.Revoked(adm) {
		t.Fatalf("unrevoked admission marked revoked")
	}

	// Block entry for source node in same network revokes admission and blocks new token.
	st := baseState(2, keyID, pub)
	st.Blocks = []BlockEntry{{NetworkID: testNetworkID, NodeID: testSourceID, RevokedBefore: testIssuedAt}}
	if err := v.SetState(st); err != nil {
		t.Fatal(err)
	}
	if !v.Revoked(adm) {
		t.Fatalf("source-blocked admission not revoked")
	}
	if _, err := admitForTest(v, makeWire(0x02, testIssuedAt), now); err != ErrRefused {
		t.Fatalf("source-blocked token admitted: %v", err)
	}
	// Token issued strictly after cutoff is allowed.
	if _, err := admitForTest(v, makeWire(0x03, testIssuedAt+1), now); err != nil {
		t.Fatalf("post-cutoff token refused: %v", err)
	}

	// Block entry for dest node revokes as well.
	st.Revision = 3
	st.Blocks = []BlockEntry{{NetworkID: testNetworkID, NodeID: testDestID, RevokedBefore: testIssuedAt}}
	if err := v.SetState(st); err != nil {
		t.Fatal(err)
	}
	if !v.Revoked(adm) {
		t.Fatalf("dest-blocked admission not revoked")
	}

	// Same node_id in another network does not match (tenant isolation).
	st.Revision = 4
	st.Blocks = []BlockEntry{{NetworkID: testOtherNetID, NodeID: testSourceID, RevokedBefore: testIssuedAt + 100}}
	if err := v.SetState(st); err != nil {
		t.Fatal(err)
	}
	if v.Revoked(adm) {
		t.Fatalf("cross-network block falsely revoked admission")
	}

	// Duplicate entries for the same (network, node) retain the maximum cutoff.
	st.Revision = 5
	st.Blocks = []BlockEntry{
		{NetworkID: testNetworkID, NodeID: testSourceID, RevokedBefore: testIssuedAt + 10},
		{NetworkID: testNetworkID, NodeID: testSourceID, RevokedBefore: testIssuedAt - 1},
	}
	if err := v.SetState(st); err != nil {
		t.Fatal(err)
	}
	if _, err := admitForTest(v, makeWire(0x04, testIssuedAt+5), now); err != ErrRefused {
		t.Fatalf("max duplicate cutoff ignored: %v", err)
	}

	// Installation-wide cutoff revokes matching sessions.
	st.Revision = 6
	st.Blocks = nil
	st.HasGlobalCutoff = true
	st.GlobalCutoff = testIssuedAt
	if err := v.SetState(st); err != nil {
		t.Fatal(err)
	}
	if !v.Revoked(adm) {
		t.Fatalf("global cutoff did not revoke admission")
	}
	if _, err := admitForTest(v, makeWire(0x05, testIssuedAt), now); err != ErrRefused {
		t.Fatalf("global cutoff did not refuse token: %v", err)
	}
	if _, err := admitForTest(v, makeWire(0x06, testIssuedAt+1), now); err != nil {
		t.Fatalf("post-global-cutoff token refused: %v", err)
	}

	// Exactly 4096 block entries allowed; 4097 refused.
	blocks := make([]BlockEntry, MaxBlockEntries)
	for i := range blocks {
		blocks[i] = BlockEntry{
			NetworkID:     testNetworkID,
			NodeID:        fmt.Sprintf("00000000-0000-4000-8000-%012x", i+1),
			RevokedBefore: testIssuedAt,
		}
	}
	if err := v.SetState(State{Revision: 7, RelayID: testRelayID, ControllerID: testControllerID, Blocks: blocks}); err != nil {
		t.Fatalf("4096 blocks rejected: %v", err)
	}
	blocks = append(blocks, BlockEntry{
		NetworkID:     testNetworkID,
		NodeID:        fmt.Sprintf("00000000-0000-4000-8000-%012x", MaxBlockEntries+1),
		RevokedBefore: testIssuedAt,
	})
	if err := v.SetState(State{Revision: 8, RelayID: testRelayID, ControllerID: testControllerID, Blocks: blocks}); err != ErrInvalidState {
		t.Fatalf("4097 blocks accepted: %v", err)
	}
}

func TestRelayToken_KeyRotationOverlap(t *testing.T) {
	priv1, pub1, keyID1 := syntheticKeyPair(0x81)
	priv2, pub2, keyID2 := syntheticKeyPair(0xa1)
	v := NewVerifier()
	now := time.Unix(testIssuedAt+10, 0)

	signWith := func(priv ed25519.PrivateKey, id [KeyIDSize]byte, tid byte) []byte {
		tok, err := baseClaims(id, tid).Sign(priv)
		if err != nil {
			t.Fatal(err)
		}
		w, _ := tok.Bytes()
		return w
	}

	// Phase 1: K1 active.
	if err := v.SetState(baseState(1, keyID1, pub1)); err != nil {
		t.Fatal(err)
	}
	admK1, err := admitForTest(v, signWith(priv1, keyID1, 0x01), now)
	if err != nil {
		t.Fatal(err)
	}

	// Phase 2: overlap with K1 verify-only + K2 active.
	if err := v.SetState(State{
		Revision:     2,
		RelayID:      testRelayID,
		ControllerID: testControllerID,
		Keys: []VerificationKey{
			{KeyID: keyID1, PublicKey: pub1, HasNotAfter: true, NotAfter: testIssuedAt + 600},
			{KeyID: keyID2, PublicKey: pub2},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := admitForTest(v, signWith(priv1, keyID1, 0x02), now); err != nil {
		t.Fatalf("K1 refused during overlap: %v", err)
	}
	if _, err := admitForTest(v, signWith(priv2, keyID2, 0x03), now); err != nil {
		t.Fatalf("K2 refused during overlap: %v", err)
	}

	// Phase 3: K1 dropped after normal rotation. New K1 tokens refused; open K1
	// session continues because relays check keys at admission only (section 14.2).
	if err := v.SetState(baseState(3, keyID2, pub2)); err != nil {
		t.Fatal(err)
	}
	if _, err := admitForTest(v, signWith(priv1, keyID1, 0x04), now); err != ErrRefused {
		t.Fatalf("retired K1 admitted: %v", err)
	}
	if v.Revoked(admK1) {
		t.Fatalf("normal rotation unexpectedly ended open K1 session")
	}

	// Phase 4: compromise zero-overlap cut using GlobalCutoff (the mechanism the
	// current section 13.8 state feed supports without a compromised-key field).
	if err := v.SetState(State{
		Revision:        4,
		RelayID:         testRelayID,
		ControllerID:    testControllerID,
		Keys:            []VerificationKey{{KeyID: keyID2, PublicKey: pub2}},
		HasGlobalCutoff: true,
		GlobalCutoff:    testIssuedAt,
	}); err != nil {
		t.Fatal(err)
	}
	if !v.Revoked(admK1) {
		t.Fatalf("compromise cutoff did not end open K1 session")
	}
}

func TestRelayToken_CompromisedKeyList(t *testing.T) {
	priv, pub, keyID := syntheticKeyPair(0xa1)
	_, pub2, keyID2 := syntheticKeyPair(0xa9)
	v := NewVerifier()
	if err := v.SetState(baseState(1, keyID, pub)); err != nil {
		t.Fatal(err)
	}
	// The holder of a stolen key can write any issue time inside the skew.
	c := baseClaims(keyID, 0x01)
	c.IssuedAt += MaxClockSkewSeconds
	c.NotBefore = c.IssuedAt
	c.ExpiresAt = c.IssuedAt + MaxTokenTTLSeconds
	c.SessionMax = c.IssuedAt + MaxSessionSeconds
	tok, err := c.Sign(priv)
	if err != nil {
		t.Fatal(err)
	}
	w, _ := tok.Bytes()
	adm, err := admitForTest(v, w, time.Unix(testIssuedAt, 0))
	if err != nil {
		t.Fatal(err)
	}

	st := baseState(2, keyID2, pub2)
	st.CompromisedKeys = [][KeyIDSize]byte{keyID}
	if err := v.SetState(st); err != nil {
		t.Fatal(err)
	}
	if !v.Revoked(adm) {
		t.Fatal("open pair under a compromised key was not revoked")
	}

	many := make([][KeyIDSize]byte, MaxCompromisedKeys+1)
	for i := range many {
		many[i][0] = byte(i + 1)
	}
	for name, list := range map[string][][KeyIDSize]byte{
		"also a verification key": {keyID2},
		"duplicate":               {keyID, keyID},
		"zero":                    {{}},
		"over the limit":          many,
	} {
		bad := baseState(3, keyID2, pub2)
		bad.CompromisedKeys = list
		if err := v.SetState(bad); err != ErrInvalidState {
			t.Fatalf("%s: SetState = %v, want ErrInvalidState", name, err)
		}
	}
	full := baseState(3, keyID2, pub2)
	full.CompromisedKeys = many[:MaxCompromisedKeys]
	if err := v.SetState(full); err != nil {
		t.Fatalf("full compromised list refused: %v", err)
	}
}

func TestRelayToken_ControllerOutageADR045Conflict(t *testing.T) {
	priv, pub, keyID := syntheticKeyPair(0xb1)
	mono := time.Unix(2000, 0)
	v := NewVerifier(WithMonotonicClock(func() time.Time { return mono }))
	if err := v.SetState(baseState(1, keyID, pub)); err != nil {
		t.Fatal(err)
	}

	sign := func(tid byte) []byte {
		tok, err := baseClaims(keyID, tid).Sign(priv)
		if err != nil {
			t.Fatal(err)
		}
		w, _ := tok.Bytes()
		return w
	}

	// Open session admitted before outage.
	adm, err := admitForTest(v, sign(0x01), time.Unix(testIssuedAt+10, 0))
	if err != nil {
		t.Fatal(err)
	}

	// Advance 10 minutes: past both the 5 min token TTL and 5 min state freshness.
	mono = mono.Add(10 * time.Minute)
	if !mono.Before(adm.Deadline) {
		t.Fatalf("open session expired at 10 min; want alive until session_max")
	}
	if v.Revoked(adm) {
		t.Fatalf("open session falsely revoked during outage")
	}
	// Unused token fails closed during outage (ADR-165).
	if _, err := admitForTest(v, sign(0x02), time.Unix(testIssuedAt+600, 0)); err != ErrRefused {
		t.Fatalf("unused token accepted after 5 min outage: %v", err)
	}
	// Even a valid-window token fails closed once the state feed is stale > 5 min.
	if _, err := admitForTest(v, sign(0x03), time.Unix(testIssuedAt+10, 0)); err != ErrRefused {
		t.Fatalf("token accepted with stale state: %v", err)
	}
}

func TestRelayToken_AdmitWithProof_Behavior(t *testing.T) {
	priv, pub, keyID := syntheticKeyPair(0xd1)
	now := time.Unix(testIssuedAt+10, 0)

	sign := func(tid byte) []byte {
		tok, err := baseClaims(keyID, tid).Sign(priv)
		if err != nil {
			t.Fatal(err)
		}
		w, _ := tok.Bytes()
		return w
	}

	t.Run("nil_callback_refused_without_panic", func(t *testing.T) {
		cache := NewReplayCache()
		v := NewVerifier(WithReplayCache(cache))
		if err := v.SetState(baseState(1, keyID, pub)); err != nil {
			t.Fatal(err)
		}
		wire := sign(0x01)
		if _, err := v.AdmitWithProof(wire, now, nil); err != ErrRefused {
			t.Fatalf("nil callback: got %v, want ErrRefused", err)
		}
		if cache.Len() != 0 {
			t.Fatalf("nil callback polluted cache: len=%d", cache.Len())
		}
		if _, err := admitForTest(v, wire, now); err != nil {
			t.Fatalf("token unusable after nil callback: %v", err)
		}
	})

	t.Run("failed_proof_leaves_token_usable_and_hides_callback_error", func(t *testing.T) {
		cache := NewReplayCache()
		v := NewVerifier(WithReplayCache(cache))
		if err := v.SetState(baseState(1, keyID, pub)); err != nil {
			t.Fatal(err)
		}
		wire := sign(0x02)
		canary := "SYNTH" + "_PROOF_" + "CANARY_42"
		var sawMachineKey [PublicKeySize]byte
		_, err := v.AdmitWithProof(wire, now, func(c Claims) error {
			sawMachineKey = c.SourceMachinePubKey
			return errors.New(canary)
		})
		if err != ErrRefused || strings.Contains(err.Error(), canary) {
			t.Fatalf("failed proof got err=%v, want exact ErrRefused", err)
		}
		if sawMachineKey != fill32(0x03) {
			t.Fatalf("callback did not receive SourceMachinePubKey")
		}
		if cache.Len() != 0 {
			t.Fatalf("failed proof polluted cache: len=%d", cache.Len())
		}
		adm, err := admitForTest(v, wire, now)
		if err != nil {
			t.Fatalf("token unusable after failed proof: %v", err)
		}
		if adm.SourceMachinePubKey != fill32(0x03) {
			t.Fatalf("admission lost SourceMachinePubKey")
		}
	})

	t.Run("proof_does_not_hold_admission_lock", func(t *testing.T) {
		v := NewVerifier()
		if err := v.SetState(baseState(1, keyID, pub)); err != nil {
			t.Fatal(err)
		}
		w1 := sign(0x03)
		w2 := sign(0x04)
		inProof := make(chan struct{})
		release := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			_, err := v.AdmitWithProof(w1, now, func(Claims) error {
				close(inProof)
				<-release
				return nil
			})
			done <- err
		}()
		<-inProof
		if _, err := admitForTest(v, w2, now); err != nil {
			close(release)
			t.Fatalf("concurrent admission blocked during proof: %v", err)
		}
		close(release)
		if err := <-done; err != nil {
			t.Fatalf("first admission failed after release: %v", err)
		}
	})

	t.Run("revocation_during_proof_refuses_without_consuming", func(t *testing.T) {
		cache := NewReplayCache()
		v := NewVerifier(WithReplayCache(cache))
		if err := v.SetState(baseState(1, keyID, pub)); err != nil {
			t.Fatal(err)
		}
		wire := sign(0x05)
		_, err := v.AdmitWithProof(wire, now, func(Claims) error {
			st := baseState(2, keyID, pub)
			st.Blocks = []BlockEntry{{NetworkID: testNetworkID, NodeID: testSourceID, RevokedBefore: testIssuedAt}}
			return v.SetState(st)
		})
		if err != ErrRefused {
			t.Fatalf("revocation during proof: got %v, want ErrRefused", err)
		}
		if cache.Len() != 0 {
			t.Fatalf("revocation during proof consumed token: len=%d", cache.Len())
		}
	})

	t.Run("staleness_during_proof_refuses_without_consuming", func(t *testing.T) {
		mono := time.Unix(5000, 0)
		cache := NewReplayCache()
		v := NewVerifier(WithReplayCache(cache), WithMonotonicClock(func() time.Time { return mono }))
		if err := v.SetState(baseState(1, keyID, pub)); err != nil {
			t.Fatal(err)
		}
		wire := sign(0x06)
		_, err := v.AdmitWithProof(wire, now, func(Claims) error {
			mono = mono.Add(MaxStateAge + time.Second)
			return nil
		})
		if err != ErrRefused {
			t.Fatalf("staleness during proof: got %v, want ErrRefused", err)
		}
		if cache.Len() != 0 {
			t.Fatalf("staleness during proof consumed token: len=%d", cache.Len())
		}
	})

	t.Run("slow_proof_does_not_extend_session", func(t *testing.T) {
		mono := time.Unix(5000, 0)
		v := NewVerifier(WithMonotonicClock(func() time.Time { return mono }))
		if err := v.SetState(baseState(1, keyID, pub)); err != nil {
			t.Fatal(err)
		}
		fast, err := admitForTest(v, sign(0x16), now)
		if err != nil {
			t.Fatal(err)
		}
		slow, err := v.AdmitWithProof(sign(0x17), now, func(Claims) error {
			mono = mono.Add(9 * time.Second)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if !slow.Deadline.Equal(fast.Deadline) {
			t.Fatalf("slow proof moved the cutoff by %v", slow.Deadline.Sub(fast.Deadline))
		}
	})

	t.Run("compromised_key_during_proof_refuses_without_consuming", func(t *testing.T) {
		_, pub2, keyID2 := syntheticKeyPair(0xe1)
		cache := NewReplayCache()
		v := NewVerifier(WithReplayCache(cache))
		if err := v.SetState(baseState(1, keyID, pub)); err != nil {
			t.Fatal(err)
		}
		wire := sign(0x07)
		_, err := v.AdmitWithProof(wire, now, func(Claims) error {
			st := baseState(2, keyID2, pub2)
			st.CompromisedKeys = [][KeyIDSize]byte{keyID}
			return v.SetState(st)
		})
		if err != ErrRefused {
			t.Fatalf("compromised key during proof: got %v, want ErrRefused", err)
		}
		if cache.Len() != 0 {
			t.Fatalf("compromised key during proof consumed token: len=%d", cache.Len())
		}
	})
}

func TestRelayToken_AdmitPair_IdentityBinding(t *testing.T) {
	priv, pub, keyID := syntheticKeyPair(0xf1)
	cache := NewReplayCache()
	v := NewVerifier(WithReplayCache(cache))
	if err := v.SetState(baseState(1, keyID, pub)); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(testIssuedAt+10, 0)
	tok, err := baseClaims(keyID, 0x31).Sign(priv)
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := tok.Bytes()

	validID := Identity{
		NetworkID:           testNetworkID,
		SourceNodeID:        testSourceID,
		SourceMachinePubKey: fill32(0x03),
		SourceNodePubKey:    fill32(0x01),
	}
	mismatches := map[string]Identity{
		"wrong_network": {
			NetworkID:           testOtherNetID,
			SourceNodeID:        validID.SourceNodeID,
			SourceMachinePubKey: validID.SourceMachinePubKey,
			SourceNodePubKey:    validID.SourceNodePubKey,
		},
		"wrong_source_node": {
			NetworkID:           validID.NetworkID,
			SourceNodeID:        testDestID,
			SourceMachinePubKey: validID.SourceMachinePubKey,
			SourceNodePubKey:    validID.SourceNodePubKey,
		},
		"wrong_machine_key": {
			NetworkID:           validID.NetworkID,
			SourceNodeID:        validID.SourceNodeID,
			SourceMachinePubKey: fill32(0x04),
			SourceNodePubKey:    validID.SourceNodePubKey,
		},
		"zero_machine_key": {
			NetworkID:           validID.NetworkID,
			SourceNodeID:        validID.SourceNodeID,
			SourceMachinePubKey: [PublicKeySize]byte{},
			SourceNodePubKey:    validID.SourceNodePubKey,
		},
		"wrong_node_key": {
			NetworkID:           validID.NetworkID,
			SourceNodeID:        validID.SourceNodeID,
			SourceMachinePubKey: validID.SourceMachinePubKey,
			SourceNodePubKey:    fill32(0x09),
		},
	}
	for name, bad := range mismatches {
		if _, err := v.AdmitPair(wire, now, bad); err != ErrRefused {
			t.Fatalf("mismatch %s: got %v, want ErrRefused", name, err)
		}
		if cache.Len() != 0 {
			t.Fatalf("mismatch %s consumed token: len=%d", name, cache.Len())
		}
	}

	adm, err := v.AdmitPair(wire, now, validID)
	if err != nil {
		t.Fatalf("valid AdmitPair failed: %v", err)
	}
	if adm.Identity() != validID {
		t.Fatalf("admission Identity() mismatch")
	}
	if _, err := v.AdmitPair(wire, now, validID); err != ErrRefused {
		t.Fatalf("replayed AdmitPair admitted: %v", err)
	}
}

func TestTokenRedaction(t *testing.T) {
	priv, _, keyID := syntheticKeyPair(0xc1)
	canary := "SYNTH" + "_CANARY_" + "ctrl_9f3a"
	machCanary := fill32(0xab)
	hexMachCanary := hex.EncodeToString(machCanary[:])
	c := baseClaims(keyID, 0x77)
	c.ControllerID = canary
	c.SourceMachinePubKey = machCanary
	tok, err := c.Sign(priv)
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := tok.Bytes()
	hexWire := hex.EncodeToString(wire)
	parsed, err := Parse(wire)
	if err != nil {
		t.Fatal(err)
	}

	id := Identity{
		NetworkID:           c.NetworkID,
		SourceNodeID:        c.SourceNodeID,
		SourceMachinePubKey: machCanary,
		SourceNodePubKey:    c.SourceNodePubKey,
	}
	adm := Admission{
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

	// Token hides bytes behind two pointer levels, so even struct %+v / %#v
	// cannot traverse into raw bytes (matching internal/controller/pepper).
	type tokenWrapper struct {
		t Token
	}
	w := tokenWrapper{t: tok}

	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	logger.Info("redaction check", "tok", tok, "claims", c, "parsed", parsed, "id", id, "adm", adm)

	outputs := []string{
		fmt.Sprintf("%v", tok),
		fmt.Sprintf("%#v", tok),
		fmt.Sprintf("%s", tok),
		fmt.Sprintf("%x", tok),
		fmt.Sprintf("%q", tok),
		fmt.Sprintf("%+v", w),
		fmt.Sprintf("%#v", w),
		fmt.Sprintf("%v", c),
		fmt.Sprintf("%#v", c),
		fmt.Sprintf("%v", parsed),
		fmt.Sprintf("%#v", parsed),
		fmt.Sprintf("%v", id),
		fmt.Sprintf("%#v", id),
		fmt.Sprintf("%v", adm),
		fmt.Sprintf("%#v", adm),
		buf.String(),
	}
	for _, out := range outputs {
		if strings.Contains(out, canary) || strings.Contains(out, hexWire) || strings.Contains(out, hexMachCanary) || strings.Contains(out, "7778797a") {
			t.Fatalf("token material leaked in output: %q", out)
		}
	}
	if tok.String() != "[REDACTED]" || tok.GoString() != "[REDACTED]" {
		t.Fatalf("unexpected redaction string")
	}
	if id.String() != "[REDACTED]" || id.GoString() != "[REDACTED]" {
		t.Fatalf("unexpected identity redaction string")
	}
	if adm.String() != "[REDACTED]" || adm.GoString() != "[REDACTED]" {
		t.Fatalf("unexpected admission redaction string")
	}

	tok.Zero()
	zeroed, ok := tok.Bytes()
	if !ok {
		t.Fatalf("expected non-empty zeroed buffer")
	}
	for i, b := range zeroed {
		if b != 0 {
			t.Fatalf("byte %d not zeroed after Zero()", i)
		}
	}
}
