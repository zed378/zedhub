package netmapdigest

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

func testDiscoKey(fill byte) []byte {
	return bytes.Repeat([]byte{fill & 0x7f}, controlproto.DiscoPublicKeySize)
}

func appendExpectedDiscoKeys(dst []byte, keys ...[]byte) []byte {
	for _, k := range keys {
		dst = binary.BigEndian.AppendUint32(dst, uint32(len(k)))
		dst = append(dst, k...)
	}
	return dst
}

func buildGoldenV3Snapshot(withRelayMap bool) *controlv1.NetmapEnvelope {
	env := buildGoldenSnapshot()
	env.ProtocolMinor = 1
	snap := env.GetSnapshot()
	// Two peers with input order C then B; canonical order is B then C.
	snap.Peers = []*controlv1.PeerView{
		{
			NodeId:              vecPeerCID,
			NodePublicKey:       bytes.Repeat([]byte{0x03}, 32),
			AllowedIps:          []string{"100.64.0.3/32", "fd12:3456:1::3/128"},
			LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
			NodeKeyExpiresUnixS: 1780000000,
			DiscoPublicKey:      nil,
		},
		{
			NodeId:              vecPeerBID,
			NodePublicKey:       bytes.Repeat([]byte{0x02}, 32),
			AllowedIps:          []string{"fd12:3456:1::2/128", "100.64.0.2/32"},
			Endpoints:           []string{"198.51.100.2:51820"},
			LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
			NodeKeyExpiresUnixS: 1780000000,
			MayInitiateEcho:     true,
			DiscoPublicKey:      testDiscoKey(0x42),
		},
	}
	if withRelayMap {
		snap.RelayMap = buildGoldenRelayMap()
	}
	return env
}

func buildGoldenV3Delta(withRelayMap bool) *controlv1.NetmapEnvelope {
	delta := &controlv1.NetmapDelta{
		UpsertPeers: []*controlv1.PeerView{
			{
				NodeId:              vecPeerCID,
				NodePublicKey:       bytes.Repeat([]byte{0x03}, 32),
				AllowedIps:          []string{"100.64.0.3/32", "fd12:3456:1::3/128"},
				LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
				NodeKeyExpiresUnixS: 1780000000,
				DiscoPublicKey:      testDiscoKey(0x43),
			},
			{
				NodeId:              vecPeerBID,
				NodePublicKey:       bytes.Repeat([]byte{0x02}, 32),
				AllowedIps:          []string{"100.64.0.2/32", "fd12:3456:1::2/128"},
				LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
				NodeKeyExpiresUnixS: 1780000000,
				DiscoPublicKey:      nil,
			},
		},
		RemovePeerIds: []string{"88888888-8888-4888-8888-888888888888"},
		FilterUpdate:  &controlv1.InboundFilterUpdate{ReplaceAll: true},
	}
	if withRelayMap {
		delta.RelayMapUpdate = buildGoldenRelayMap()
	}
	return &controlv1.NetmapEnvelope{
		ProtocolMajor:   1,
		ProtocolMinor:   1,
		NetworkId:       vecNetworkID,
		RecipientNodeId: vecSelfID,
		HistoryEpoch:    7,
		Seq:             2,
		BaseSeq:         1,
		PolicyRevision:  6,
		GeneratedUnixNs: 1770000010000000000,
		Payload:         &controlv1.NetmapEnvelope_Delta{Delta: delta},
	}
}

func TestNetmapDigest_DiscoKeyV3AndP1Unchanged(t *testing.T) {
	if !strings.HasSuffix(EnvelopeDigestDomainV3, "/v3") {
		t.Fatal("v3 domain must end in /v3")
	}

	rmSorted := proto.Clone(buildGoldenRelayMap()).(*controlv1.RelayMap)
	rmSorted.Relays[0].Addresses = []string{"198.51.100.10", "2001:db8::10"}

	// Snapshot v3 without relay map.
	snapNoRM := buildGoldenV3Snapshot(false)
	baseSnap := proto.Clone(snapNoRM).(*controlv1.NetmapEnvelope)
	baseSnap.GetSnapshot().Peers[0].DiscoPublicKey = nil
	baseSnap.GetSnapshot().Peers[1].DiscoPublicKey = nil
	baseSnapPre, err := envelopePreimage(baseSnap)
	if err != nil {
		t.Fatal(err)
	}
	wantSnapNoRM := append([]byte(EnvelopeDigestDomainV3), baseSnapPre[len(EnvelopeDigestDomain):]...)
	// Canonical node_id order: vecPeerBID (has 0x42 key), then vecPeerCID (empty key).
	wantSnapNoRM = appendExpectedDiscoKeys(wantSnapNoRM, testDiscoKey(0x42), nil)
	wantSnapNoRM = append(wantSnapNoRM, 0) // relay map absent

	gotSnapNoRM, err := envelopePreimageForVersion(snapNoRM, 1)
	if err != nil {
		t.Fatalf("envelopePreimageForVersion(v3 snap no RM): %v", err)
	}
	if !bytes.Equal(gotSnapNoRM, wantSnapNoRM) {
		t.Fatalf("v3 snapshot (no relay map) preimage mismatch: got len %d, want len %d", len(gotSnapNoRM), len(wantSnapNoRM))
	}
	sumSnapNoRM := sha256.Sum256(wantSnapNoRM)
	digSnapNoRM, err := EnvelopeDigestForVersion(snapNoRM, 1)
	if err != nil {
		t.Fatal(err)
	}
	if digSnapNoRM != sumSnapNoRM {
		t.Fatalf("v3 snapshot (no relay map) digest = %s, want %s", hex.EncodeToString(digSnapNoRM[:]), hex.EncodeToString(sumSnapNoRM[:]))
	}
	if len(gotSnapNoRM) != 817 {
		t.Fatalf("v3 snapshot (no relay map) preimage len = %d, want 817", len(gotSnapNoRM))
	}
	const wantSnapNoRMHex = "a2dbd3d4c7b09d2734dcb4e0dfd9b9a16dbc40b41e8fc96d77e22ff6bb7d9169"
	if got := hex.EncodeToString(digSnapNoRM[:]); got != wantSnapNoRMHex {
		t.Fatalf("v3 snapshot (no relay map) digest = %s, want %s", got, wantSnapNoRMHex)
	}

	// Snapshot v3 with relay map.
	snapRM := buildGoldenV3Snapshot(true)
	wantSnapRM := append(bytes.Clone(wantSnapNoRM[:len(wantSnapNoRM)-1]), 1)
	wantSnapRM = appendExpectedRelayMap(wantSnapRM, rmSorted)
	gotSnapRM, err := envelopePreimageForVersion(snapRM, 1)
	if err != nil {
		t.Fatalf("envelopePreimageForVersion(v3 snap with RM): %v", err)
	}
	if !bytes.Equal(gotSnapRM, wantSnapRM) {
		t.Fatalf("v3 snapshot (with relay map) preimage mismatch: got len %d, want len %d", len(gotSnapRM), len(wantSnapRM))
	}
	digSnapRM, err := EnvelopeDigestForVersion(snapRM, 1)
	if err != nil {
		t.Fatal(err)
	}
	if digSnapRM == digSnapNoRM {
		t.Fatal("adding relay map did not change v3 snapshot digest")
	}
	if len(gotSnapRM) != 962 {
		t.Fatalf("v3 snapshot (with relay map) preimage len = %d, want 962", len(gotSnapRM))
	}
	const wantSnapRMHex = "78eefec1ae762fa7070fa5266512ebe345b895a5f4e6d2d6c71c06c7938ba397"
	if got := hex.EncodeToString(digSnapRM[:]); got != wantSnapRMHex {
		t.Fatalf("v3 snapshot (with relay map) digest = %s, want %s", got, wantSnapRMHex)
	}

	// Delta v3 without relay map.
	deltaNoRM := buildGoldenV3Delta(false)
	baseDelta := proto.Clone(deltaNoRM).(*controlv1.NetmapEnvelope)
	baseDelta.GetDelta().UpsertPeers[0].DiscoPublicKey = nil
	baseDelta.GetDelta().UpsertPeers[1].DiscoPublicKey = nil
	baseDeltaPre, err := envelopePreimage(baseDelta)
	if err != nil {
		t.Fatal(err)
	}
	wantDeltaNoRM := append([]byte(EnvelopeDigestDomainV3), baseDeltaPre[len(EnvelopeDigestDomain):]...)
	// Canonical node_id order: vecPeerBID (empty key), then vecPeerCID (0x43 key).
	wantDeltaNoRM = appendExpectedDiscoKeys(wantDeltaNoRM, nil, testDiscoKey(0x43))
	wantDeltaNoRM = append(wantDeltaNoRM, 0)

	gotDeltaNoRM, err := envelopePreimageForVersion(deltaNoRM, 1)
	if err != nil {
		t.Fatalf("envelopePreimageForVersion(v3 delta no RM): %v", err)
	}
	if !bytes.Equal(gotDeltaNoRM, wantDeltaNoRM) {
		t.Fatalf("v3 delta (no relay map) preimage mismatch: got len %d, want len %d", len(gotDeltaNoRM), len(wantDeltaNoRM))
	}
	digDeltaNoRM, err := EnvelopeDigestForVersion(deltaNoRM, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(gotDeltaNoRM) != 548 {
		t.Fatalf("v3 delta (no relay map) preimage len = %d, want 548", len(gotDeltaNoRM))
	}
	if string(gotDeltaNoRM[:len(EnvelopeDigestDomainV3)]) != EnvelopeDigestDomainV3 {
		t.Fatalf("v3 delta (no relay map) domain mismatch: %q", gotDeltaNoRM[:len(EnvelopeDigestDomainV3)])
	}
	const wantDeltaNoRMHex = "f6db95756f70607165d20772773db17f059954e2fa5417c663bc8cfb68826042"
	if got := hex.EncodeToString(digDeltaNoRM[:]); got != wantDeltaNoRMHex {
		t.Fatalf("v3 delta (no relay map) digest = %s, want %s", got, wantDeltaNoRMHex)
	}

	// Delta v3 with relay map.
	deltaRM := buildGoldenV3Delta(true)
	wantDeltaRM := append(bytes.Clone(wantDeltaNoRM[:len(wantDeltaNoRM)-1]), 1)
	wantDeltaRM = appendExpectedRelayMap(wantDeltaRM, rmSorted)
	gotDeltaRM, err := envelopePreimageForVersion(deltaRM, 1)
	if err != nil {
		t.Fatalf("envelopePreimageForVersion(v3 delta with RM): %v", err)
	}
	if !bytes.Equal(gotDeltaRM, wantDeltaRM) {
		t.Fatalf("v3 delta (with relay map) preimage mismatch: got len %d, want len %d", len(gotDeltaRM), len(wantDeltaRM))
	}
	digDeltaRM, err := EnvelopeDigestForVersion(deltaRM, 1)
	if err != nil {
		t.Fatal(err)
	}
	if digDeltaRM == digDeltaNoRM {
		t.Fatal("adding relay map did not change v3 delta digest")
	}
	if len(gotDeltaRM) != 693 {
		t.Fatalf("v3 delta (with relay map) preimage len = %d, want 693", len(gotDeltaRM))
	}
	if string(gotDeltaRM[:len(EnvelopeDigestDomainV3)]) != EnvelopeDigestDomainV3 {
		t.Fatalf("v3 delta (with relay map) domain mismatch: %q", gotDeltaRM[:len(EnvelopeDigestDomainV3)])
	}
	const wantDeltaRMHex = "06296ae3011eab78d79c45e8cd7c499c97b7742274481154d936ade798c62c9b"
	if got := hex.EncodeToString(digDeltaRM[:]); got != wantDeltaRMHex {
		t.Fatalf("v3 delta (with relay map) digest = %s, want %s", got, wantDeltaRMHex)
	}
}

func TestAuthorizationDigest_UnchangedByDiscoKey_ADR174(t *testing.T) {
	base := buildGoldenSnapshot().GetSnapshot()
	wantAuth, err := AuthorizationDigest(base)
	if err != nil {
		t.Fatal(err)
	}

	withKey := proto.Clone(base).(*controlv1.NetmapSnapshot)
	withKey.Peers[0].DiscoPublicKey = testDiscoKey(0x42)
	gotAuth, err := AuthorizationDigestForVersion(withKey, 1)
	if err != nil {
		t.Fatalf("AuthorizationDigestForVersion(1, disco key): %v", err)
	}
	if gotAuth != wantAuth {
		t.Fatal("disco_public_key altered AuthorizationDigest (violates ADR-174)")
	}

	withOtherKey := proto.Clone(base).(*controlv1.NetmapSnapshot)
	withOtherKey.Peers[0].DiscoPublicKey = testDiscoKey(0x43)
	gotOtherAuth, err := AuthorizationDigestForVersion(withOtherKey, 1)
	if err != nil {
		t.Fatal(err)
	}
	if gotOtherAuth != wantAuth {
		t.Fatal("changing disco_public_key altered AuthorizationDigest (violates ADR-174)")
	}

	// With both relay map and disco key present, AuthorizationDigest still matches P1.
	withBoth := proto.Clone(withKey).(*controlv1.NetmapSnapshot)
	withBoth.RelayMap = buildGoldenRelayMap()
	gotBothAuth, err := AuthorizationDigestForVersion(withBoth, 1)
	if err != nil {
		t.Fatal(err)
	}
	if gotBothAuth != wantAuth {
		t.Fatal("relay map + disco_public_key altered AuthorizationDigest (violates ADR-171/ADR-174)")
	}
}

func TestV3SensitivitySortingAndRefusals(t *testing.T) {
	snapA := buildGoldenV3Snapshot(true)
	snapB := proto.Clone(snapA).(*controlv1.NetmapEnvelope)
	peers := snapB.GetSnapshot().Peers
	peers[0], peers[1] = peers[1], peers[0]

	beforeA := proto.Clone(snapA)
	dA, err := EnvelopeDigestForVersion(snapA, 1)
	if err != nil {
		t.Fatal(err)
	}
	dB, err := EnvelopeDigestForVersion(snapB, 1)
	if err != nil {
		t.Fatal(err)
	}
	if dA != dB {
		t.Fatal("peer input order altered v3 EnvelopeDigest")
	}
	if !proto.Equal(snapA, beforeA) {
		t.Fatal("EnvelopeDigestForVersion mutated caller message")
	}

	// Changing a peer's disco key alters v3 digest.
	mutKey := proto.Clone(snapA).(*controlv1.NetmapEnvelope)
	mutKey.GetSnapshot().Peers[1].DiscoPublicKey = testDiscoKey(0x44)
	dMut, err := EnvelopeDigestForVersion(mutKey, 1)
	if err != nil {
		t.Fatal(err)
	}
	if dMut == dA {
		t.Fatal("disco key change did not alter v3 EnvelopeDigest")
	}

	// Swapping which peer owns the key alters v3 digest.
	swapped := proto.Clone(snapA).(*controlv1.NetmapEnvelope)
	swapped.GetSnapshot().Peers[0].DiscoPublicKey = testDiscoKey(0x42)
	swapped.GetSnapshot().Peers[1].DiscoPublicKey = nil
	dSwap, err := EnvelopeDigestForVersion(swapped, 1)
	if err != nil {
		t.Fatal(err)
	}
	if dSwap == dA {
		t.Fatal("swapping disco key between peers did not alter v3 EnvelopeDigest")
	}

	// nil relay map vs empty RelayMap{Revision: 1} must differ on v3 (presence flag 0 vs 1).
	noRM := buildGoldenV3Snapshot(false)
	emptyRM := buildGoldenV3Snapshot(false)
	emptyRM.GetSnapshot().RelayMap = &controlv1.RelayMap{Revision: 1}
	dNoRM, err := EnvelopeDigestForVersion(noRM, 1)
	if err != nil {
		t.Fatal(err)
	}
	dEmptyRM, err := EnvelopeDigestForVersion(emptyRM, 1)
	if err != nil {
		t.Fatal(err)
	}
	if dNoRM == dEmptyRM {
		t.Fatal("v3 nil relay map collided with empty relay map")
	}

	// Disco key refused on minor 0 for both digests.
	if _, err := EnvelopeDigest(noRM); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("1.0 EnvelopeDigest accepted disco_public_key: %v", err)
	}
	if _, err := AuthorizationDigest(noRM.GetSnapshot()); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("1.0 AuthorizationDigest accepted disco_public_key: %v", err)
	}

	// Invalid (zero / wrong-length) disco key refused on minor 1.
	zeroKey := buildGoldenV3Snapshot(false)
	zeroKey.GetSnapshot().Peers[1].DiscoPublicKey = make([]byte, controlproto.DiscoPublicKeySize)
	if _, err := EnvelopeDigestForVersion(zeroKey, 1); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("1.1 EnvelopeDigest accepted zero disco_public_key: %v", err)
	}
	if _, err := AuthorizationDigestForVersion(zeroKey.GetSnapshot(), 1); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("1.1 AuthorizationDigest accepted zero disco_public_key: %v", err)
	}

	// Duplicate non-empty disco key refused on minor 1.
	dupKey := buildGoldenV3Snapshot(false)
	dupKey.GetSnapshot().Peers[0].DiscoPublicKey = testDiscoKey(0x42)
	if _, err := EnvelopeDigestForVersion(dupKey, 1); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("1.1 EnvelopeDigest accepted duplicate disco_public_key: %v", err)
	}
	if _, err := AuthorizationDigestForVersion(dupKey.GetSnapshot(), 1); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("1.1 AuthorizationDigest accepted duplicate disco_public_key: %v", err)
	}
}
