package netmapdigest

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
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
		Peers:         []*controlv1.PeerView{multiA.Peers[1], multiA.Peers[0]},
		InboundGrants: []*controlv1.InboundEchoGrant{multiA.InboundGrants[1], multiA.InboundGrants[0]},
	}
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
