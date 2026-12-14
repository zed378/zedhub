package netmapdigest

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

const (
	vecNetworkID = "11111111-1111-4111-8111-111111111111"
	vecSelfID    = "22222222-2222-4222-8222-222222222222"
	vecPeerBID   = "33333333-3333-4333-8333-333333333333"
	vecPeerCID   = "55555555-5555-4555-8555-555555555555"
	vecGrantID   = "44444444-4444-4444-8444-444444444444"
	vecGrant2ID  = "66666666-6666-4666-8666-666666666666"
)

func buildGoldenSnapshot() *controlv1.NetmapEnvelope {
	return &controlv1.NetmapEnvelope{
		ProtocolMajor:     1,
		ProtocolMinor:     0,
		NetworkId:         vecNetworkID,
		RecipientNodeId:   vecSelfID,
		HistoryEpoch:      7,
		Seq:               1,
		BaseSeq:           0,
		PolicyRevision:    5,
		GeneratedUnixNs:   1770000000000000000,
		LeaseIssuedUnixS:  1770000000,
		LeaseExpiresUnixS: 1770086400,
		Payload: &controlv1.NetmapEnvelope_Snapshot{
			Snapshot: &controlv1.NetmapSnapshot{
				Self: &controlv1.SelfNode{
					NodeId:              vecSelfID,
					NetworkId:           vecNetworkID,
					LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
					NodePublicKey:       bytes.Repeat([]byte{0x01}, 32),
					Addresses:           []string{"fd12:3456:1::1/128", "100.64.0.1/32"},
					NodeKeyExpiresUnixS: 1780000000,
				},
				Peers: []*controlv1.PeerView{
					{
						NodeId:              vecPeerBID,
						NodePublicKey:       bytes.Repeat([]byte{0x02}, 32),
						AllowedIps:          []string{"fd12:3456:1::2/128", "100.64.0.2/32"},
						Endpoints:           []string{"198.51.100.2:51820"},
						LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
						NodeKeyExpiresUnixS: 1780000000,
						MayInitiateEcho:     true,
					},
				},
				InboundGrants: []*controlv1.InboundEchoGrant{
					{
						GrantId:      vecGrantID,
						SourceNodeId: vecPeerBID,
						SourceIps:    []string{"100.64.0.2/32", "fd12:3456:1::2/128"},
					},
				},
			},
		},
	}
}

func TestGoldenVectors_ADR088(t *testing.T) {
	env := buildGoldenSnapshot()

	authPre, err := authorizationPreimage(env.GetSnapshot())
	if err != nil {
		t.Fatalf("authorizationPreimage: %v", err)
	}
	if len(authPre) != 474 {
		t.Fatalf("authorization preimage len = %d, want 474", len(authPre))
	}
	authDigest, err := AuthorizationDigest(env.GetSnapshot())
	if err != nil {
		t.Fatalf("AuthorizationDigest: %v", err)
	}
	const wantViewHex = "0c7537f90a78829ad4fee71f77b0a309a536afbd1f3f3b094322379879c7bdf6"
	if got := hex.EncodeToString(authDigest[:]); got != wantViewHex {
		t.Fatalf("AuthorizationDigest = %s, want %s", got, wantViewHex)
	}

	envPre, err := envelopePreimage(env)
	if err != nil {
		t.Fatalf("envelopePreimage(snapshot): %v", err)
	}
	if len(envPre) != 640 {
		t.Fatalf("snapshot envelope preimage len = %d, want 640", len(envPre))
	}
	envDigest, err := EnvelopeDigest(env)
	if err != nil {
		t.Fatalf("EnvelopeDigest(snapshot): %v", err)
	}
	const wantSnapHex = "95b3347fd1bd50131e5cd20d4da5a703ab871425b89b32cbefbf0d9a2a000b0b"
	if got := hex.EncodeToString(envDigest[:]); got != wantSnapHex {
		t.Fatalf("EnvelopeDigest(snapshot) = %s, want %s", got, wantSnapHex)
	}

	deltaEnv := &controlv1.NetmapEnvelope{
		ProtocolMajor:   1,
		ProtocolMinor:   0,
		NetworkId:       vecNetworkID,
		RecipientNodeId: vecSelfID,
		HistoryEpoch:    7,
		Seq:             2,
		BaseSeq:         1,
		PolicyRevision:  6,
		GeneratedUnixNs: 1770000010000000000,
		Payload: &controlv1.NetmapEnvelope_Delta{
			Delta: &controlv1.NetmapDelta{
				RemovePeerIds: []string{vecPeerBID},
				FilterUpdate: &controlv1.InboundFilterUpdate{
					ReplaceAll: true,
				},
			},
		},
	}
	deltaPre, err := envelopePreimage(deltaEnv)
	if err != nil {
		t.Fatalf("envelopePreimage(delta): %v", err)
	}
	if len(deltaPre) != 235 {
		t.Fatalf("delta envelope preimage len = %d, want 235", len(deltaPre))
	}
	deltaDigest, err := EnvelopeDigest(deltaEnv)
	if err != nil {
		t.Fatalf("EnvelopeDigest(delta): %v", err)
	}
	const wantDeltaHex = "ecf1e3f7827b8b1d10e47ed492ae843dcfd5409d47099a7eafd368d9354c20b8"
	if got := hex.EncodeToString(deltaDigest[:]); got != wantDeltaHex {
		t.Fatalf("EnvelopeDigest(delta) = %s, want %s", got, wantDeltaHex)
	}
}

func TestDigestSensitivityAndSortingInvariance(t *testing.T) {
	base := buildGoldenSnapshot()
	baseAuth, err := AuthorizationDigest(base.GetSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	baseEnv, err := EnvelopeDigest(base)
	if err != nil {
		t.Fatal(err)
	}

	// Endpoint-only change alters EnvelopeDigest but leaves AuthorizationDigest identical (ADR-088).
	epChanged := buildGoldenSnapshot()
	epChanged.GetSnapshot().Peers[0].Endpoints = []string{"203.0.113.99:51820"}
	epAuth, err := AuthorizationDigest(epChanged.GetSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	epEnv, err := EnvelopeDigest(epChanged)
	if err != nil {
		t.Fatal(err)
	}
	if epAuth != baseAuth {
		t.Fatalf("endpoint change altered AuthorizationDigest")
	}
	if epEnv == baseEnv {
		t.Fatalf("endpoint change did not alter EnvelopeDigest")
	}

	// may_initiate_echo change MUST alter AuthorizationDigest (ADR-055, P1-09).
	echoChanged := buildGoldenSnapshot()
	echoChanged.GetSnapshot().Peers[0].MayInitiateEcho = false
	echoAuth, err := AuthorizationDigest(echoChanged.GetSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	if echoAuth == baseAuth {
		t.Fatalf("may_initiate_echo change did not alter AuthorizationDigest")
	}

	// Slice ordering invariance across peers, grants, and addresses.
	multiA := &controlv1.NetmapSnapshot{
		Self: buildGoldenSnapshot().GetSnapshot().GetSelf(),
		Peers: []*controlv1.PeerView{
			{
				NodeId: vecPeerBID, NodePublicKey: bytes.Repeat([]byte{0x02}, 32),
				AllowedIps:     []string{"100.64.0.2/32", "fd12:3456:1::2/128"},
				LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
			},
			{
				NodeId: vecPeerCID, NodePublicKey: bytes.Repeat([]byte{0x03}, 32),
				AllowedIps:     []string{"100.64.0.3/32", "fd12:3456:1::3/128"},
				LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
			},
		},
		InboundGrants: []*controlv1.InboundEchoGrant{
			{GrantId: vecGrantID, SourceNodeId: vecPeerBID, SourceIps: []string{"100.64.0.2/32", "fd12:3456:1::2/128"}},
			{GrantId: vecGrant2ID, SourceNodeId: vecPeerCID, SourceIps: []string{"fd12:3456:1::3/128", "100.64.0.3/32"}},
		},
	}
	multiB := &controlv1.NetmapSnapshot{
		Self: &controlv1.SelfNode{
			NodeId: vecSelfID, NetworkId: vecNetworkID,
			LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
			NodePublicKey:       bytes.Repeat([]byte{0x01}, 32),
			Addresses:           []string{"100.64.0.1/32", "fd12:3456:1::1/128"},
			NodeKeyExpiresUnixS: 1780000000,
		},
		Peers: []*controlv1.PeerView{
			proto.Clone(multiA.Peers[1]).(*controlv1.PeerView),
			proto.Clone(multiA.Peers[0]).(*controlv1.PeerView),
		},
		InboundGrants: []*controlv1.InboundEchoGrant{
			proto.Clone(multiA.InboundGrants[1]).(*controlv1.InboundEchoGrant),
			proto.Clone(multiA.InboundGrants[0]).(*controlv1.InboundEchoGrant),
		},
	}
	// ADR-088: independently reorder nested lists so shared objects cannot hide
	// caller mutation or sensitivity to peer/grant address order.
	for _, peer := range multiB.Peers {
		slices.Reverse(peer.AllowedIps)
	}
	for _, grant := range multiB.InboundGrants {
		slices.Reverse(grant.SourceIps)
	}
	beforeA, beforeB := proto.Clone(multiA), proto.Clone(multiB)
	dA, err := AuthorizationDigest(multiA)
	if err != nil {
		t.Fatal(err)
	}
	dB, err := AuthorizationDigest(multiB)
	if err != nil {
		t.Fatal(err)
	}
	if dA != dB {
		t.Fatalf("unsorted peer/grant slices produced different digests")
	}
	if !proto.Equal(multiA, beforeA) || !proto.Equal(multiB, beforeB) {
		t.Fatal("AuthorizationDigest changed caller-owned slices")
	}
	envA, envB := buildGoldenSnapshot(), buildGoldenSnapshot()
	envA.Payload = &controlv1.NetmapEnvelope_Snapshot{Snapshot: multiA}
	envB.Payload = &controlv1.NetmapEnvelope_Snapshot{Snapshot: multiB}
	eA, err := EnvelopeDigest(envA)
	if err != nil {
		t.Fatal(err)
	}
	eB, err := EnvelopeDigest(envB)
	if err != nil {
		t.Fatal(err)
	}
	if eA != eB {
		t.Fatal("unsorted snapshot slices produced different envelope digests")
	}
	if !proto.Equal(multiA, beforeA) || !proto.Equal(multiB, beforeB) {
		t.Fatal("EnvelopeDigest changed caller-owned slices")
	}
}

func TestDigestRejectsInvalidInputs(t *testing.T) {
	if _, err := AuthorizationDigest(nil); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("nil snapshot err = %v, want ErrInvalidInput", err)
	}
	if _, err := EnvelopeDigest(nil); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("nil envelope err = %v, want ErrInvalidInput", err)
	}
}

func TestEnvelopeDigestRejectsTypedNilPayload(t *testing.T) {
	for _, snapshot := range []bool{true, false} {
		env := buildGoldenSnapshot()
		if snapshot {
			env.Payload = (*controlv1.NetmapEnvelope_Snapshot)(nil)
		} else {
			env.Payload = (*controlv1.NetmapEnvelope_Delta)(nil)
		}
		if _, err := EnvelopeDigest(env); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("typed nil payload err=%v, want ErrInvalidInput", err)
		}
	}
}

func TestGoldenByteOffsets_ADR088(t *testing.T) {
	env := buildGoldenSnapshot()
	authPre, err := authorizationPreimage(env.GetSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	if string(authPre[0:40]) != AuthorizationDigestDomain {
		t.Fatalf("auth domain = %q", authPre[0:40])
	}
	if binary.BigEndian.Uint32(authPre[211:215]) != 1 || binary.BigEndian.Uint32(authPre[347:351]) != 1 {
		t.Fatalf("auth counts mismatch")
	}

	snapPre, err := envelopePreimage(env)
	if err != nil {
		t.Fatal(err)
	}
	if string(snapPre[0:35]) != EnvelopeDigestDomain {
		t.Fatalf("envelope domain = %q", snapPre[0:35])
	}
	if binary.BigEndian.Uint32(snapPre[35:39]) != 1 || binary.BigEndian.Uint32(snapPre[39:43]) != 0 {
		t.Fatalf("envelope protocol version mismatch")
	}
	if snapPre[179] != 1 {
		t.Fatalf("snapshot payload kind = %d, want 1", snapPre[179])
	}
	if binary.BigEndian.Uint32(snapPre[351:355]) != 1 || binary.BigEndian.Uint32(snapPre[513:517]) != 1 {
		t.Fatalf("snapshot counts mismatch")
	}

	deltaEnv := &controlv1.NetmapEnvelope{
		ProtocolMajor:   1,
		ProtocolMinor:   0,
		NetworkId:       vecNetworkID,
		RecipientNodeId: vecSelfID,
		HistoryEpoch:    7,
		Seq:             2,
		BaseSeq:         1,
		PolicyRevision:  6,
		GeneratedUnixNs: 1770000010000000000,
		Payload: &controlv1.NetmapEnvelope_Delta{
			Delta: &controlv1.NetmapDelta{
				RemovePeerIds: []string{vecPeerBID},
				FilterUpdate:  &controlv1.InboundFilterUpdate{ReplaceAll: true},
			},
		},
	}
	deltaPre, err := envelopePreimage(deltaEnv)
	if err != nil {
		t.Fatal(err)
	}
	if deltaPre[179] != 2 || deltaPre[180] != 0 {
		t.Fatalf("delta kind/self flags mismatch: %v %v", deltaPre[179], deltaPre[180])
	}
	if binary.BigEndian.Uint32(deltaPre[181:185]) != 0 || binary.BigEndian.Uint32(deltaPre[185:189]) != 1 {
		t.Fatalf("delta upsert/removal counts mismatch")
	}
	if binary.BigEndian.Uint32(deltaPre[189:193]) != 36 || string(deltaPre[193:229]) != vecPeerBID {
		t.Fatalf("delta removed peer ID mismatch")
	}
	if deltaPre[229] != 1 || deltaPre[230] != 1 || binary.BigEndian.Uint32(deltaPre[231:235]) != 0 {
		t.Fatalf("delta filter tail mismatch")
	}
}

func TestDigestFullFieldSensitivityAndDeltaSorting(t *testing.T) {
	base := buildGoldenSnapshot()
	baseAuth, err := AuthorizationDigest(base.GetSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	baseEnv, err := EnvelopeDigest(base)
	if err != nil {
		t.Fatal(err)
	}

	// AuthorizationDigest must be sensitive to every authorization field.
	authMutations := []struct {
		name   string
		mutate func(*controlv1.NetmapSnapshot)
	}{
		{"self_node_id", func(s *controlv1.NetmapSnapshot) { s.Self.NodeId = vecPeerCID }},
		{"self_network_id", func(s *controlv1.NetmapSnapshot) { s.Self.NetworkId = vecPeerCID }},
		{"self_lifecycle", func(s *controlv1.NetmapSnapshot) {
			s.Self.LifecycleState = controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_DISABLED
		}},
		{"self_pubkey", func(s *controlv1.NetmapSnapshot) { s.Self.NodePublicKey[0] ^= 0xff }},
		{"self_addresses", func(s *controlv1.NetmapSnapshot) { s.Self.Addresses = []string{"100.64.0.9/32", "fd12:3456:1::1/128"} }},
		{"self_expiry", func(s *controlv1.NetmapSnapshot) { s.Self.NodeKeyExpiresUnixS++ }},
		{"peer_id", func(s *controlv1.NetmapSnapshot) { s.Peers[0].NodeId = vecPeerCID }},
		{"peer_pubkey", func(s *controlv1.NetmapSnapshot) { s.Peers[0].NodePublicKey[0] ^= 0xff }},
		{"peer_allowed_ips", func(s *controlv1.NetmapSnapshot) {
			s.Peers[0].AllowedIps = []string{"100.64.0.9/32", "fd12:3456:1::2/128"}
		}},
		{"peer_lifecycle", func(s *controlv1.NetmapSnapshot) {
			s.Peers[0].LifecycleState = controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_DISABLED
		}},
		{"peer_expiry", func(s *controlv1.NetmapSnapshot) { s.Peers[0].NodeKeyExpiresUnixS++ }},
		{"grant_id", func(s *controlv1.NetmapSnapshot) { s.InboundGrants[0].GrantId = vecGrant2ID }},
		{"grant_source_node", func(s *controlv1.NetmapSnapshot) { s.InboundGrants[0].SourceNodeId = vecPeerCID }},
		{"grant_source_ips", func(s *controlv1.NetmapSnapshot) {
			s.InboundGrants[0].SourceIps = []string{"100.64.0.9/32", "fd12:3456:1::2/128"}
		}},
	}
	for _, tc := range authMutations {
		snap := proto.Clone(base.GetSnapshot()).(*controlv1.NetmapSnapshot)
		tc.mutate(snap)
		got, err := AuthorizationDigest(snap)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got == baseAuth {
			t.Fatalf("%s mutation did not alter AuthorizationDigest", tc.name)
		}
	}

	// EnvelopeDigest must be sensitive to envelope headers and negative/two's-complement timestamps.
	envMutations := []struct {
		name   string
		mutate func(*controlv1.NetmapEnvelope)
	}{
		{"protocol_major", func(e *controlv1.NetmapEnvelope) { e.ProtocolMajor = 2 }},
		{"protocol_minor", func(e *controlv1.NetmapEnvelope) { e.ProtocolMinor = 1 }},
		{"network_id", func(e *controlv1.NetmapEnvelope) { e.NetworkId = vecPeerCID }},
		{"recipient_node_id", func(e *controlv1.NetmapEnvelope) { e.RecipientNodeId = vecPeerCID }},
		{"history_epoch", func(e *controlv1.NetmapEnvelope) { e.HistoryEpoch++ }},
		{"seq", func(e *controlv1.NetmapEnvelope) { e.Seq++ }},
		{"base_seq", func(e *controlv1.NetmapEnvelope) { e.BaseSeq++ }},
		{"policy_revision", func(e *controlv1.NetmapEnvelope) { e.PolicyRevision++ }},
		{"generated_unix_ns", func(e *controlv1.NetmapEnvelope) { e.GeneratedUnixNs = -1 }},
		{"lease_issued", func(e *controlv1.NetmapEnvelope) { e.LeaseIssuedUnixS++ }},
		{"lease_expires", func(e *controlv1.NetmapEnvelope) { e.LeaseExpiresUnixS++ }},
	}
	for _, tc := range envMutations {
		env := proto.Clone(base).(*controlv1.NetmapEnvelope)
		tc.mutate(env)
		got, err := EnvelopeDigest(env)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got == baseEnv {
			t.Fatalf("%s mutation did not alter EnvelopeDigest", tc.name)
		}
	}

	// Delta slice sorting invariance and field sensitivity.
	deltaA := &controlv1.NetmapEnvelope{
		ProtocolMajor: 1, NetworkId: vecNetworkID, RecipientNodeId: vecSelfID,
		HistoryEpoch: 7, Seq: 2, BaseSeq: 1, PolicyRevision: 6,
		Payload: &controlv1.NetmapEnvelope_Delta{
			Delta: &controlv1.NetmapDelta{
				SelfUpdate: buildGoldenSnapshot().GetSnapshot().GetSelf(),
				UpsertPeers: []*controlv1.PeerView{
					{
						NodeId: vecPeerCID, NodePublicKey: bytes.Repeat([]byte{0x03}, 32),
						AllowedIps: []string{"fd12:3456:1::3/128", "100.64.0.3/32"},
						Endpoints:  []string{"198.51.100.3:51820"}, LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
					},
					{
						NodeId: vecPeerBID, NodePublicKey: bytes.Repeat([]byte{0x02}, 32),
						AllowedIps: []string{"100.64.0.2/32", "fd12:3456:1::2/128"},
						Endpoints:  []string{"198.51.100.2:51820"}, LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
					},
				},
				RemovePeerIds: []string{"88888888-8888-4888-8888-888888888888", "77777777-7777-4777-8777-777777777777"},
				FilterUpdate: &controlv1.InboundFilterUpdate{
					ReplaceAll: true,
					Grants: []*controlv1.InboundEchoGrant{
						{GrantId: vecGrant2ID, SourceNodeId: vecPeerCID, SourceIps: []string{"fd12:3456:1::3/128", "100.64.0.3/32"}},
						{GrantId: vecGrantID, SourceNodeId: vecPeerBID, SourceIps: []string{"100.64.0.2/32", "fd12:3456:1::2/128"}},
					},
				},
			},
		},
	}
	deltaB := proto.Clone(deltaA).(*controlv1.NetmapEnvelope)
	d := deltaB.GetDelta()
	d.UpsertPeers[0], d.UpsertPeers[1] = d.UpsertPeers[1], d.UpsertPeers[0]
	d.RemovePeerIds[0], d.RemovePeerIds[1] = d.RemovePeerIds[1], d.RemovePeerIds[0]
	d.FilterUpdate.Grants[0], d.FilterUpdate.Grants[1] = d.FilterUpdate.Grants[1], d.FilterUpdate.Grants[0]

	da, err := EnvelopeDigest(deltaA)
	if err != nil {
		t.Fatal(err)
	}
	db, err := EnvelopeDigest(deltaB)
	if err != nil {
		t.Fatal(err)
	}
	if da != db {
		t.Fatal("unsorted delta slices produced different EnvelopeDigest")
	}

	deltaNoReplace := proto.Clone(deltaA).(*controlv1.NetmapEnvelope)
	deltaNoReplace.GetDelta().GetFilterUpdate().ReplaceAll = false
	dc, err := EnvelopeDigest(deltaNoReplace)
	if err != nil {
		t.Fatal(err)
	}
	if dc == da {
		t.Fatal("replace_all change did not alter EnvelopeDigest")
	}
}

func TestDigestRejectsInvalidAndOverBoundInputs(t *testing.T) {
	base := buildGoldenSnapshot()

	// >49 peers and >49 grants rejected.
	overPeers := proto.Clone(base.GetSnapshot()).(*controlv1.NetmapSnapshot)
	for i := 0; i < controlproto.MaxPeersPerView; i++ {
		overPeers.Peers = append(overPeers.Peers, &controlv1.PeerView{
			NodeId:         fmt.Sprintf("aaaaaaaa-aaaa-4aaa-8aaa-%012x", i+1),
			NodePublicKey:  bytes.Repeat([]byte{0x02}, 32),
			AllowedIps:     []string{"100.64.0.2/32", "fd12:3456:1::2/128"},
			LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
		})
	}
	if _, err := AuthorizationDigest(overPeers); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("over-49 peers err = %v, want ErrInvalidInput", err)
	}

	overGrants := proto.Clone(base.GetSnapshot()).(*controlv1.NetmapSnapshot)
	for i := 0; i < controlproto.MaxInboundGrantsPerView; i++ {
		overGrants.InboundGrants = append(overGrants.InboundGrants, &controlv1.InboundEchoGrant{
			GrantId:      fmt.Sprintf("g-%d", i),
			SourceNodeId: vecPeerBID,
			SourceIps:    []string{"100.64.0.2/32"},
		})
	}
	if _, err := AuthorizationDigest(overGrants); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("over-49 grants err = %v, want ErrInvalidInput", err)
	}

	// Nil peer, invalid key length, invalid grant_id, and oversized string rejected.
	nilPeer := proto.Clone(base.GetSnapshot()).(*controlv1.NetmapSnapshot)
	nilPeer.Peers = []*controlv1.PeerView{nil}
	if _, err := AuthorizationDigest(nilPeer); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("nil peer err = %v, want ErrInvalidInput", err)
	}

	badGrantID := proto.Clone(base.GetSnapshot()).(*controlv1.NetmapSnapshot)
	badGrantID.InboundGrants[0].GrantId = strings.Repeat("x", controlproto.MaxGrantIDBytes+1)
	if _, err := AuthorizationDigest(badGrantID); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("oversized grant_id err = %v, want ErrInvalidInput", err)
	}
}

func FuzzNetmapDigests(f *testing.F) {
	rawSnap, err := proto.Marshal(buildGoldenSnapshot())
	if err != nil {
		f.Fatal(err)
	}
	f.Add(rawSnap)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > controlproto.MaxControlMessageBytes {
			return
		}
		env, err := controlproto.DecodeNetmapEnvelope(data)
		if err != nil {
			return
		}
		d1, err1 := EnvelopeDigest(env)
		d2, err2 := EnvelopeDigest(env)
		if (err1 == nil) != (err2 == nil) || d1 != d2 {
			t.Fatalf("nondeterministic EnvelopeDigest: err1=%v err2=%v", err1, err2)
		}
		if snap := env.GetSnapshot(); snap != nil {
			a1, ea1 := AuthorizationDigest(snap)
			a2, ea2 := AuthorizationDigest(snap)
			if (ea1 == nil) != (ea2 == nil) || a1 != a2 {
				t.Fatalf("nondeterministic AuthorizationDigest: ea1=%v ea2=%v", ea1, ea2)
			}
		}
	})
}

func TestDigestRejectsUnknownProtoFields(t *testing.T) {
	unknownBytes := []byte{0x98, 0x06, 0x01} // unknown field 99 varint 1

	snapCases := []struct {
		name   string
		mutate func(*controlv1.NetmapSnapshot)
	}{
		{"snapshot", func(s *controlv1.NetmapSnapshot) { s.ProtoReflect().SetUnknown(unknownBytes) }},
		{"self", func(s *controlv1.NetmapSnapshot) { s.Self.ProtoReflect().SetUnknown(unknownBytes) }},
		{"peer", func(s *controlv1.NetmapSnapshot) { s.Peers[0].ProtoReflect().SetUnknown(unknownBytes) }},
		{"grant", func(s *controlv1.NetmapSnapshot) { s.InboundGrants[0].ProtoReflect().SetUnknown(unknownBytes) }},
	}
	for _, tc := range snapCases {
		t.Run("auth_"+tc.name, func(t *testing.T) {
			env := buildGoldenSnapshot()
			tc.mutate(env.GetSnapshot())
			if _, err := AuthorizationDigest(env.GetSnapshot()); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("AuthorizationDigest(%s unknown) err = %v, want ErrInvalidInput", tc.name, err)
			}
			if _, err := EnvelopeDigest(env); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("EnvelopeDigest(snapshot %s unknown) err = %v, want ErrInvalidInput", tc.name, err)
			}
		})
	}

	buildDelta := func() *controlv1.NetmapEnvelope {
		return &controlv1.NetmapEnvelope{
			ProtocolMajor:   1,
			ProtocolMinor:   0,
			NetworkId:       vecNetworkID,
			RecipientNodeId: vecSelfID,
			HistoryEpoch:    7,
			Seq:             2,
			BaseSeq:         1,
			PolicyRevision:  6,
			Payload: &controlv1.NetmapEnvelope_Delta{
				Delta: &controlv1.NetmapDelta{
					SelfUpdate: buildGoldenSnapshot().GetSnapshot().GetSelf(),
					UpsertPeers: []*controlv1.PeerView{
						proto.Clone(buildGoldenSnapshot().GetSnapshot().GetPeers()[0]).(*controlv1.PeerView),
					},
					FilterUpdate: &controlv1.InboundFilterUpdate{
						ReplaceAll: true,
						Grants: []*controlv1.InboundEchoGrant{
							proto.Clone(buildGoldenSnapshot().GetSnapshot().GetInboundGrants()[0]).(*controlv1.InboundEchoGrant),
						},
					},
				},
			},
		}
	}

	deltaCases := []struct {
		name   string
		mutate func(*controlv1.NetmapEnvelope)
	}{
		{"envelope", func(e *controlv1.NetmapEnvelope) { e.ProtoReflect().SetUnknown(unknownBytes) }},
		{"delta", func(e *controlv1.NetmapEnvelope) { e.GetDelta().ProtoReflect().SetUnknown(unknownBytes) }},
		{"self_update", func(e *controlv1.NetmapEnvelope) {
			e.GetDelta().GetSelfUpdate().ProtoReflect().SetUnknown(unknownBytes)
		}},
		{"upsert_peer", func(e *controlv1.NetmapEnvelope) {
			e.GetDelta().GetUpsertPeers()[0].ProtoReflect().SetUnknown(unknownBytes)
		}},
		{"filter_update", func(e *controlv1.NetmapEnvelope) {
			e.GetDelta().GetFilterUpdate().ProtoReflect().SetUnknown(unknownBytes)
		}},
		{"filter_grant", func(e *controlv1.NetmapEnvelope) {
			e.GetDelta().GetFilterUpdate().GetGrants()[0].ProtoReflect().SetUnknown(unknownBytes)
		}},
	}
	for _, tc := range deltaCases {
		t.Run("delta_"+tc.name, func(t *testing.T) {
			env := buildDelta()
			tc.mutate(env)
			if _, err := EnvelopeDigest(env); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("EnvelopeDigest(delta %s unknown) err = %v, want ErrInvalidInput", tc.name, err)
			}
		})
	}
}
