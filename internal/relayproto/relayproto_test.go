package relayproto

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/relaytoken"
	relayv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/relay/v1"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

const (
	testControllerID = "controller.test"
	testRelayID      = "55555555-5555-4555-8555-555555555555"
	testNetworkID    = "11111111-1111-4111-8111-111111111111"
	testNodeID       = "22222222-2222-4222-8222-222222222222"
	testTimeUnix     = int64(1770000000)
)

func syntheticPubKey(seedStart byte) ([PublicKeySize]byte, [KeyIDSize]byte, ed25519.PrivateKey) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = seedStart + byte(i)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	var pub [PublicKeySize]byte
	copy(pub[:], priv[ed25519.SeedSize:])
	return pub, relaytoken.KeyID(pub), priv
}

func testUUID(n int) string {
	return fmt.Sprintf("00000000-0000-4000-8000-%012x", n)
}

func ptrInt64(v int64) *int64 { return &v }

func mustMarshal(t testing.TB, msg proto.Message) []byte {
	t.Helper()
	b, err := proto.Marshal(msg)
	if err != nil {
		t.Fatalf("proto.Marshal: %v", err)
	}
	return b
}

func wrapHello(h *relayv1.RelayHello) *relayv1.FetchStateRequest {
	return &relayv1.FetchStateRequest{
		Payload: &relayv1.FetchStateRequest_Hello{Hello: h},
	}
}

func wrapProof(p *relayv1.RelayProof) *relayv1.FetchStateRequest {
	return &relayv1.FetchStateRequest{
		Payload: &relayv1.FetchStateRequest_Proof{Proof: p},
	}
}

func wrapChallenge(c *relayv1.RelayChallenge) *relayv1.FetchStateResponse {
	return &relayv1.FetchStateResponse{
		Payload: &relayv1.FetchStateResponse_Challenge{Challenge: c},
	}
}

func wrapState(s *relayv1.RelayState) *relayv1.FetchStateResponse {
	return &relayv1.FetchStateResponse{
		Payload: &relayv1.FetchStateResponse_State{State: s},
	}
}

func validHello() *relayv1.RelayHello {
	return &relayv1.RelayHello{
		RelayId:      testRelayID,
		MinimumMajor: 1,
		MaximumMajor: 1,
		MinimumMinor: 0,
		MaximumMinor: 0,
	}
}

func validChallenge() *relayv1.RelayChallenge {
	nonce := make([]byte, NonceSize)
	for i := range nonce {
		nonce[i] = byte(i + 1)
	}
	return &relayv1.RelayChallenge{
		Nonce:         nonce,
		ControllerId:  testControllerID,
		SelectedMajor: 1,
		SelectedMinor: 0,
	}
}

func validProof() *relayv1.RelayProof {
	sig := make([]byte, SignatureSize)
	for i := range sig {
		sig[i] = byte(0x80 + i)
	}
	return &relayv1.RelayProof{Signature: sig}
}

func validState() *relayv1.RelayState {
	pub, kid, _ := syntheticPubKey(0x10)
	_, compKID, _ := syntheticPubKey(0x40)
	return &relayv1.RelayState{
		Revision: 1,
		Keys: []*relayv1.RelayVerificationKey{
			{KeyId: kid[:], PublicKey: pub[:]},
		},
		CompromisedKeyIds:   [][]byte{compKID[:]},
		Blocks:              []*relayv1.RelayBlock{{NetworkId: testNetworkID, NodeId: testNodeID, RevokedBeforeUnixS: testTimeUnix}},
		RevokedBeforeUnixS:  ptrInt64(testTimeUnix),
		ControllerTimeUnixS: testTimeUnix,
	}
}

func TestDecode_RoundTripAndDirectionEnforcement(t *testing.T) {
	helloBytes := mustMarshal(t, wrapHello(validHello()))
	proofBytes := mustMarshal(t, wrapProof(validProof()))
	challengeBytes := mustMarshal(t, wrapChallenge(validChallenge()))
	stateBytes := mustMarshal(t, wrapState(validState()))

	if got, err := DecodeRelayHello(helloBytes); err != nil || !proto.Equal(got, validHello()) {
		t.Fatalf("DecodeRelayHello failed: err=%v got=%v", err, got)
	}
	if got, err := DecodeRelayProof(proofBytes); err != nil || !proto.Equal(got, validProof()) {
		t.Fatalf("DecodeRelayProof failed: err=%v got=%v", err, got)
	}
	if got, err := DecodeRelayChallenge(challengeBytes); err != nil || !proto.Equal(got, validChallenge()) {
		t.Fatalf("DecodeRelayChallenge failed: err=%v got=%v", err, got)
	}
	if got, err := DecodeRelayState(stateBytes); err != nil || !proto.Equal(got, validState()) {
		t.Fatalf("DecodeRelayState failed: err=%v got=%v", err, got)
	}

	// Wrong kind or direction must always be refused.
	for _, tc := range []struct {
		name string
		fn   func([]byte) error
		raw  []byte
	}{
		{"hello given proof", func(b []byte) error { _, err := DecodeRelayHello(b); return err }, proofBytes},
		{"hello given challenge", func(b []byte) error { _, err := DecodeRelayHello(b); return err }, challengeBytes},
		{"hello given state", func(b []byte) error { _, err := DecodeRelayHello(b); return err }, stateBytes},
		{"proof given hello", func(b []byte) error { _, err := DecodeRelayProof(b); return err }, helloBytes},
		{"proof given challenge", func(b []byte) error { _, err := DecodeRelayProof(b); return err }, challengeBytes},
		{"proof given state", func(b []byte) error { _, err := DecodeRelayProof(b); return err }, stateBytes},
		{"challenge given hello", func(b []byte) error { _, err := DecodeRelayChallenge(b); return err }, helloBytes},
		{"challenge given proof", func(b []byte) error { _, err := DecodeRelayChallenge(b); return err }, proofBytes},
		{"challenge given state", func(b []byte) error { _, err := DecodeRelayChallenge(b); return err }, stateBytes},
		{"state given hello", func(b []byte) error { _, err := DecodeRelayState(b); return err }, helloBytes},
		{"state given proof", func(b []byte) error { _, err := DecodeRelayState(b); return err }, proofBytes},
		{"state given challenge", func(b []byte) error { _, err := DecodeRelayState(b); return err }, challengeBytes},
		{"hello empty", func(b []byte) error { _, err := DecodeRelayHello(b); return err }, nil},
		{"proof empty", func(b []byte) error { _, err := DecodeRelayProof(b); return err }, nil},
		{"challenge empty", func(b []byte) error { _, err := DecodeRelayChallenge(b); return err }, nil},
		{"state empty", func(b []byte) error { _, err := DecodeRelayState(b); return err }, nil},
	} {
		if err := tc.fn(tc.raw); err == nil {
			t.Fatalf("%s: expected error, got nil", tc.name)
		}
	}
}

func TestVersionNegotiation(t *testing.T) {
	cases := []struct {
		name    string
		hello   *relayv1.RelayHello
		want    ProtocolVersion
		wantErr error
	}{
		{"exact 1.0", &relayv1.RelayHello{RelayId: testRelayID, MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 0}, ProtocolVersion{1, 0}, nil},
		{"wider minor", &relayv1.RelayHello{RelayId: testRelayID, MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 5}, ProtocolVersion{1, 0}, nil},
		{"wider major", &relayv1.RelayHello{RelayId: testRelayID, MinimumMajor: 1, MaximumMajor: 2, MinimumMinor: 0, MaximumMinor: 2}, ProtocolVersion{1, 0}, nil},
		{"nil hello", nil, ProtocolVersion{}, ErrUnsupportedVersion},
		{"zero min major", &relayv1.RelayHello{RelayId: testRelayID, MinimumMajor: 0, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 0}, ProtocolVersion{}, ErrUnsupportedVersion},
		{"zero max major", &relayv1.RelayHello{RelayId: testRelayID, MinimumMajor: 0, MaximumMajor: 0, MinimumMinor: 0, MaximumMinor: 0}, ProtocolVersion{}, ErrUnsupportedVersion},
		{"inverted major", &relayv1.RelayHello{RelayId: testRelayID, MinimumMajor: 2, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 0}, ProtocolVersion{}, ErrUnsupportedVersion},
		{"inverted minor", &relayv1.RelayHello{RelayId: testRelayID, MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 2, MaximumMinor: 1}, ProtocolVersion{}, ErrUnsupportedVersion},
		{"major 2 only", &relayv1.RelayHello{RelayId: testRelayID, MinimumMajor: 2, MaximumMajor: 2, MinimumMinor: 0, MaximumMinor: 0}, ProtocolVersion{}, ErrUnsupportedVersion},
		{"minor 1 only", &relayv1.RelayHello{RelayId: testRelayID, MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 1, MaximumMinor: 2}, ProtocolVersion{}, ErrUnsupportedVersion},
	}
	for _, tc := range cases {
		got, err := NegotiateVersion(tc.hello)
		if tc.wantErr != nil {
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("%s: err=%v, want %v", tc.name, err, tc.wantErr)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Fatalf("%s: got (%v, %v), want (%v, nil)", tc.name, got, err, tc.want)
		}
	}

	// Well-formed unsupported version range is accepted by DecodeRelayHello so caller gets ErrUnsupportedVersion from NegotiateVersion.
	hello2 := mustMarshal(t, wrapHello(&relayv1.RelayHello{
		RelayId:      testRelayID,
		MinimumMajor: 2,
		MaximumMajor: 2,
		MinimumMinor: 0,
		MaximumMinor: 0,
	}))
	decoded, err := DecodeRelayHello(hello2)
	if err != nil {
		t.Fatalf("DecodeRelayHello(2.0..2.0) failed: %v", err)
	}
	if _, err := NegotiateVersion(decoded); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("NegotiateVersion(2.0..2.0) err=%v, want ErrUnsupportedVersion", err)
	}

	// ValidateVersionSelection checks controller choice against offered range.
	ch := validChallenge()
	if ver, err := ValidateVersionSelection(validHello(), ch); err != nil || ver != (ProtocolVersion{1, 0}) {
		t.Fatalf("ValidateVersionSelection valid failed: ver=%v err=%v", ver, err)
	}
	badCh := validChallenge()
	badCh.SelectedMinor = 1
	if _, err := ValidateVersionSelection(validHello(), badCh); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("ValidateVersionSelection bad minor err=%v, want ErrUnsupportedVersion", err)
	}
}

func TestLimitsAndMaxStateMeasurement(t *testing.T) {
	// Outer exact limit vs limit+1 checks.
	if err := prescanMessage(make([]byte, MaxHelloMessageBytes), kindFetchStateRequestHello, MaxHelloMessageBytes); errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("exact 1024-byte hello hit ErrMessageTooLarge: %v", err)
	}
	if _, err := DecodeRelayHello(make([]byte, MaxHelloMessageBytes+1)); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("1025-byte hello err=%v, want ErrMessageTooLarge", err)
	}
	if _, err := DecodeRelayProof(make([]byte, MaxProofMessageBytes+1)); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("1025-byte proof err=%v, want ErrMessageTooLarge", err)
	}
	if _, err := DecodeRelayChallenge(make([]byte, MaxChallengeMessageBytes+1)); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("1025-byte challenge err=%v, want ErrMessageTooLarge", err)
	}
	if err := prescanMessage(make([]byte, MaxStateMessageBytes), kindFetchStateResponseState, MaxStateMessageBytes); errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("exact 512 KiB state hit ErrMessageTooLarge: %v", err)
	}
	if _, err := DecodeRelayState(make([]byte, MaxStateMessageBytes+1)); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("512 KiB + 1 state err=%v, want ErrMessageTooLarge", err)
	}

	// Build a valid maximum RelayState: 4 keys, 16 compromised key IDs, 4096 blocks, max positive int64 timestamps.
	maxState := &relayv1.RelayState{
		Revision:            math.MaxUint64,
		Keys:                make([]*relayv1.RelayVerificationKey, 0, MaxVerificationKeys),
		CompromisedKeyIds:   make([][]byte, 0, MaxCompromisedKeys),
		Blocks:              make([]*relayv1.RelayBlock, 0, MaxBlockEntries),
		RevokedBeforeUnixS:  ptrInt64(math.MaxInt64),
		ControllerTimeUnixS: math.MaxInt64,
	}
	for i := 0; i < MaxVerificationKeys; i++ {
		pub, kid, _ := syntheticPubKey(byte(i * 4))
		maxState.Keys = append(maxState.Keys, &relayv1.RelayVerificationKey{
			KeyId:         kid[:],
			PublicKey:     pub[:],
			NotAfterUnixS: ptrInt64(math.MaxInt64),
		})
	}
	for i := 0; i < MaxCompromisedKeys; i++ {
		_, kid, _ := syntheticPubKey(byte(0x80 + i))
		maxState.CompromisedKeyIds = append(maxState.CompromisedKeyIds, kid[:])
	}
	for i := 0; i < MaxBlockEntries; i++ {
		maxState.Blocks = append(maxState.Blocks, &relayv1.RelayBlock{
			NetworkId:          testNetworkID,
			NodeId:             testUUID(i + 1),
			RevokedBeforeUnixS: math.MaxInt64,
		})
	}
	maxRaw := mustMarshal(t, wrapState(maxState))
	const expectedMaxStateWireBytes = 360867
	t.Logf("measured max FetchStateResponse(RelayState) wire size: %d bytes (limit %d bytes)", len(maxRaw), MaxStateMessageBytes)
	if len(maxRaw) != expectedMaxStateWireBytes {
		t.Fatalf("max state size = %d, want %d", len(maxRaw), expectedMaxStateWireBytes)
	}
	if len(maxRaw) > MaxStateMessageBytes {
		t.Fatalf("max state size %d exceeds 512 KiB limit %d", len(maxRaw), MaxStateMessageBytes)
	}
	decoded, err := DecodeRelayState(maxRaw)
	if err != nil {
		t.Fatalf("DecodeRelayState(maxState) failed: %v", err)
	}
	if !proto.Equal(decoded, maxState) {
		t.Fatal("max state round-trip mismatch")
	}

	// Collection limit + 1 refused.
	overKeys := proto.Clone(maxState).(*relayv1.RelayState)
	pub5, kid5, _ := syntheticPubKey(0x60)
	overKeys.Keys = append(overKeys.Keys, &relayv1.RelayVerificationKey{KeyId: kid5[:], PublicKey: pub5[:]})
	if _, err := DecodeRelayState(mustMarshal(t, wrapState(overKeys))); !errors.Is(err, ErrCollectionLimit) {
		t.Fatalf("5 keys err=%v, want ErrCollectionLimit", err)
	}

	overComp := proto.Clone(maxState).(*relayv1.RelayState)
	_, comp17, _ := syntheticPubKey(0xe0)
	overComp.CompromisedKeyIds = append(overComp.CompromisedKeyIds, comp17[:])
	if _, err := DecodeRelayState(mustMarshal(t, wrapState(overComp))); !errors.Is(err, ErrCollectionLimit) {
		t.Fatalf("17 compromised keys err=%v, want ErrCollectionLimit", err)
	}

	overBlocks := proto.Clone(maxState).(*relayv1.RelayState)
	overBlocks.Blocks = append(overBlocks.Blocks, &relayv1.RelayBlock{
		NetworkId:          testNetworkID,
		NodeId:             testUUID(MaxBlockEntries + 1),
		RevokedBeforeUnixS: testTimeUnix,
	})
	if _, err := DecodeRelayState(mustMarshal(t, wrapState(overBlocks))); !errors.Is(err, ErrCollectionLimit) {
		t.Fatalf("4097 blocks err=%v, want ErrCollectionLimit", err)
	}

	// Exact controller_id length bounds (1 accepted, 255 accepted, 0 and 256 refused).
	for _, tc := range []struct {
		n       int
		wantErr bool
	}{
		{0, true},
		{1, false},
		{MaxControllerIDBytes, false},
		{MaxControllerIDBytes + 1, true},
	} {
		ch := validChallenge()
		ch.ControllerId = strings.Repeat("c", tc.n)
		_, err := DecodeRelayChallenge(mustMarshal(t, wrapChallenge(ch)))
		if (err != nil) != tc.wantErr {
			t.Fatalf("controller_id len %d: err=%v, wantErr=%v", tc.n, err, tc.wantErr)
		}
	}
}

func TestPrescan_UnknownWrongTypeDuplicateBadLengths(t *testing.T) {
	// Helper to wrap raw inner bytes in field 1 or 2.
	wrapRaw := func(field protowire.Number, inner []byte) []byte {
		var out []byte
		out = protowire.AppendTag(out, field, protowire.BytesType)
		out = protowire.AppendBytes(out, inner)
		return out
	}

	// Unknown field in outer and inner messages.
	var unkField []byte
	unkField = protowire.AppendTag(unkField, 99, protowire.VarintType)
	unkField = protowire.AppendVarint(unkField, 1)

	helloWithUnk := append(mustMarshal(t, validHello()), unkField...)
	if _, err := DecodeRelayHello(wrapRaw(1, helloWithUnk)); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("hello unknown field err=%v, want ErrMalformedMessage", err)
	}
	if _, err := DecodeRelayHello(append(mustMarshal(t, wrapHello(validHello())), unkField...)); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("outer unknown field err=%v, want ErrMalformedMessage", err)
	}

	// Wrong wire type (relay_id as varint).
	var badWire []byte
	badWire = protowire.AppendTag(badWire, 1, protowire.VarintType)
	badWire = protowire.AppendVarint(badWire, 42)
	if _, err := DecodeRelayHello(wrapRaw(1, badWire)); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("wrong wire type err=%v, want ErrMalformedMessage", err)
	}

	// Duplicate singular field.
	var dupSig []byte
	sig := make([]byte, SignatureSize)
	dupSig = protowire.AppendTag(dupSig, 1, protowire.BytesType)
	dupSig = protowire.AppendBytes(dupSig, sig)
	dupSig = protowire.AppendTag(dupSig, 1, protowire.BytesType)
	dupSig = protowire.AppendBytes(dupSig, sig)
	if _, err := DecodeRelayProof(wrapRaw(2, dupSig)); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("duplicate singular field err=%v, want ErrMalformedMessage", err)
	}

	// Group wire type rejected.
	var grp []byte
	grp = protowire.AppendTag(grp, 1, protowire.StartGroupType)
	grp = protowire.AppendTag(grp, 1, protowire.EndGroupType)
	if _, err := DecodeRelayHello(wrapRaw(1, grp)); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("group wire type err=%v, want ErrMalformedMessage", err)
	}

	// uint32 overflow (> math.MaxUint32) rejected before proto.Unmarshal truncates.
	var overflowMajor []byte
	overflowMajor = protowire.AppendTag(overflowMajor, 1, protowire.BytesType)
	overflowMajor = protowire.AppendBytes(overflowMajor, []byte(testRelayID))
	overflowMajor = protowire.AppendTag(overflowMajor, 2, protowire.VarintType)
	overflowMajor = protowire.AppendVarint(overflowMajor, uint64(math.MaxUint32)+2)
	overflowMajor = protowire.AppendTag(overflowMajor, 3, protowire.VarintType)
	overflowMajor = protowire.AppendVarint(overflowMajor, 1)
	if _, err := DecodeRelayHello(wrapRaw(1, overflowMajor)); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("uint32 overflow err=%v, want ErrMalformedMessage", err)
	}

	// Empty inner payload refused.
	if _, err := DecodeRelayHello(wrapRaw(1, nil)); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("empty inner hello err=%v, want ErrMalformedMessage", err)
	}
	if _, err := DecodeRelayState(wrapRaw(2, nil)); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("empty inner state err=%v, want ErrMalformedMessage", err)
	}

	// Fixed-length violations refused in prescan.
	for _, n := range []int{0, NonceSize - 1, NonceSize + 1} {
		ch := validChallenge()
		ch.Nonce = make([]byte, n)
		if _, err := DecodeRelayChallenge(mustMarshal(t, wrapChallenge(ch))); err == nil {
			t.Fatalf("accepted challenge nonce len %d", n)
		}
	}
	for _, n := range []int{0, SignatureSize - 1, SignatureSize + 1} {
		p := validProof()
		p.Signature = make([]byte, n)
		if _, err := DecodeRelayProof(mustMarshal(t, wrapProof(p))); err == nil {
			t.Fatalf("accepted proof signature len %d", n)
		}
	}
	for _, n := range []int{0, KeyIDSize - 1, KeyIDSize + 1} {
		s := validState()
		s.Keys[0].KeyId = make([]byte, n)
		if _, err := DecodeRelayState(mustMarshal(t, wrapState(s))); err == nil {
			t.Fatalf("accepted key_id len %d", n)
		}
		s2 := validState()
		s2.CompromisedKeyIds = [][]byte{make([]byte, n)}
		if _, err := DecodeRelayState(mustMarshal(t, wrapState(s2))); err == nil {
			t.Fatalf("accepted compromised_key_id len %d", n)
		}
	}
	for _, n := range []int{0, PublicKeySize - 1, PublicKeySize + 1} {
		s := validState()
		s.Keys[0].PublicKey = make([]byte, n)
		if _, err := DecodeRelayState(mustMarshal(t, wrapState(s))); err == nil {
			t.Fatalf("accepted public_key len %d", n)
		}
	}
}

func TestValidateRelayState_Rules(t *testing.T) {
	pub1, kid1, _ := syntheticPubKey(0x10)
	pub2, kid2, _ := syntheticPubKey(0x20)
	zeroKID := make([]byte, KeyIDSize)
	zeroPub := make([]byte, PublicKeySize)

	cases := []struct {
		name   string
		mutate func(*relayv1.RelayState)
	}{
		{"zero revision", func(s *relayv1.RelayState) { s.Revision = 0 }},
		{"zero controller time", func(s *relayv1.RelayState) { s.ControllerTimeUnixS = 0 }},
		{"negative controller time", func(s *relayv1.RelayState) { s.ControllerTimeUnixS = -1 }},
		{"zero global cutoff when set", func(s *relayv1.RelayState) { s.RevokedBeforeUnixS = ptrInt64(0) }},
		{"negative global cutoff when set", func(s *relayv1.RelayState) { s.RevokedBeforeUnixS = ptrInt64(-5) }},
		{"key_id mismatch", func(s *relayv1.RelayState) { s.Keys[0].KeyId = kid2[:] }},
		{"zero key_id", func(s *relayv1.RelayState) { s.Keys[0].KeyId = zeroKID }},
		{"zero public_key", func(s *relayv1.RelayState) {
			s.Keys[0].PublicKey = zeroPub
			var zp [PublicKeySize]byte
			id := relaytoken.KeyID(zp)
			s.Keys[0].KeyId = id[:]
		}},
		{"duplicate key", func(s *relayv1.RelayState) {
			s.Keys = append(s.Keys, &relayv1.RelayVerificationKey{KeyId: kid1[:], PublicKey: pub1[:]})
		}},
		{"key not_after zero", func(s *relayv1.RelayState) { s.Keys[0].NotAfterUnixS = ptrInt64(0) }},
		{"key not_after negative", func(s *relayv1.RelayState) { s.Keys[0].NotAfterUnixS = ptrInt64(-1) }},
		{"compromised overlaps active key", func(s *relayv1.RelayState) { s.CompromisedKeyIds = [][]byte{kid1[:]} }},
		{"compromised zero", func(s *relayv1.RelayState) { s.CompromisedKeyIds = [][]byte{zeroKID} }},
		{"compromised duplicate", func(s *relayv1.RelayState) {
			s.CompromisedKeyIds = [][]byte{kid2[:], kid2[:]}
		}},
		{"nil key element", func(s *relayv1.RelayState) { s.Keys = append(s.Keys, nil) }},
		{"nil block element", func(s *relayv1.RelayState) { s.Blocks = append(s.Blocks, nil) }},
		{"block bad network uuid", func(s *relayv1.RelayState) { s.Blocks[0].NetworkId = "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA" }},
		{"block bad node uuid", func(s *relayv1.RelayState) { s.Blocks[0].NodeId = "not-a-uuid" }},
		{"block zero cutoff", func(s *relayv1.RelayState) { s.Blocks[0].RevokedBeforeUnixS = 0 }},
		{"block negative cutoff", func(s *relayv1.RelayState) { s.Blocks[0].RevokedBeforeUnixS = -1 }},
	}
	for _, tc := range cases {
		s := validState()
		tc.mutate(s)
		if err := ValidateRelayState(s); err == nil {
			t.Fatalf("%s: expected error, got nil", tc.name)
		}
		if _, err := ToRelayTokenState(s, testRelayID, testControllerID); err == nil {
			t.Fatalf("%s: ToRelayTokenState expected error, got nil", tc.name)
		}
	}

	// Empty keys, empty compromised, empty blocks, absent global cutoff are all valid.
	minimal := &relayv1.RelayState{
		Revision:            1,
		ControllerTimeUnixS: testTimeUnix,
	}
	if err := ValidateRelayState(minimal); err != nil {
		t.Fatalf("minimal valid state rejected: %v", err)
	}
	if _, err := ToRelayTokenState(minimal, testRelayID, testControllerID); err != nil {
		t.Fatalf("ToRelayTokenState(minimal) failed: %v", err)
	}
	_ = pub2
}

func FuzzDecodeFetchStateRequest(f *testing.F) {
	f.Add(mustMarshal(f, wrapHello(validHello())))
	f.Add(mustMarshal(f, wrapProof(validProof())))
	f.Add([]byte{})
	f.Add([]byte{0x0a, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		h, hErr := DecodeRelayHello(data)
		p, pErr := DecodeRelayProof(data)
		if hErr == nil && pErr == nil {
			t.Fatal("same input decoded as both hello and proof")
		}
		if hErr == nil {
			reencoded, err := proto.Marshal(wrapHello(h))
			if err != nil {
				t.Fatalf("re-encode hello: %v", err)
			}
			if len(reencoded) > MaxHelloMessageBytes {
				t.Fatalf("re-encoded hello exceeds limit: %d", len(reencoded))
			}
			redecoded, err := DecodeRelayHello(reencoded)
			if err != nil || !proto.Equal(h, redecoded) {
				t.Fatalf("hello re-decode mismatch: err=%v", err)
			}
		}
		if pErr == nil {
			reencoded, err := proto.Marshal(wrapProof(p))
			if err != nil {
				t.Fatalf("re-encode proof: %v", err)
			}
			if len(reencoded) > MaxProofMessageBytes {
				t.Fatalf("re-encoded proof exceeds limit: %d", len(reencoded))
			}
			redecoded, err := DecodeRelayProof(reencoded)
			if err != nil || !proto.Equal(p, redecoded) {
				t.Fatalf("proof re-decode mismatch: err=%v", err)
			}
		}
	})
}

func FuzzDecodeFetchStateResponse(f *testing.F) {
	f.Add(mustMarshal(f, wrapChallenge(validChallenge())))
	f.Add(mustMarshal(f, wrapState(validState())))
	f.Add([]byte{})
	f.Add([]byte{0x12, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		c, cErr := DecodeRelayChallenge(data)
		s, sErr := DecodeRelayState(data)
		if cErr == nil && sErr == nil {
			t.Fatal("same input decoded as both challenge and state")
		}
		if cErr == nil {
			reencoded, err := proto.Marshal(wrapChallenge(c))
			if err != nil {
				t.Fatalf("re-encode challenge: %v", err)
			}
			if len(reencoded) > MaxChallengeMessageBytes {
				t.Fatalf("re-encoded challenge exceeds limit: %d", len(reencoded))
			}
			redecoded, err := DecodeRelayChallenge(reencoded)
			if err != nil || !proto.Equal(c, redecoded) {
				t.Fatalf("challenge re-decode mismatch: err=%v", err)
			}
		}
		if sErr == nil {
			reencoded, err := proto.Marshal(wrapState(s))
			if err != nil {
				t.Fatalf("re-encode state: %v", err)
			}
			if len(reencoded) > MaxStateMessageBytes {
				t.Fatalf("re-encoded state exceeds limit: %d", len(reencoded))
			}
			redecoded, err := DecodeRelayState(reencoded)
			if err != nil || !proto.Equal(s, redecoded) {
				t.Fatalf("state re-decode mismatch: err=%v", err)
			}
		}
	})
}
