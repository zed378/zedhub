package controlproto

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/preauthkey"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/encoding/protowire"
)

// TestAB04_LimitControlMessageTopLevelBounds checks the exact MaxControlMessageBytes
// wire gate on AgentMessage, ControllerMessage, and SubscribeNetmapRequest
// (ADR-046, AB-04). Because inner field limits are smaller than 1 MiB, a buffer
// of exactly MaxControlMessageBytes must pass the size check (failing malformed
// decoding instead) while MaxControlMessageBytes+1 must fail with ErrMessageTooLarge.
func TestAB04_LimitControlMessageTopLevelBounds(t *testing.T) {
	decoders := []struct {
		name string
		fn   func([]byte) error
	}{
		{"AgentMessage", func(b []byte) error { _, err := DecodeAgentMessage(b); return err }},
		{"AgentMessage 1.1", func(b []byte) error { _, err := DecodeAgentMessageForVersion(b, 1); return err }},
		{"ControllerMessage", func(b []byte) error { _, err := DecodeControllerMessage(b); return err }},
		{"ControllerMessage 1.1", func(b []byte) error { _, err := DecodeControllerMessageForVersion(b, 1); return err }},
		{"SubscribeNetmapRequest", func(b []byte) error { _, err := DecodeSubscribeNetmapRequest(b); return err }},
	}
	for _, tc := range decoders {
		t.Run(tc.name, func(t *testing.T) {
			atLimit := make([]byte, MaxControlMessageBytes)
			if err := tc.fn(atLimit); errors.Is(err, ErrMessageTooLarge) {
				t.Fatalf("at MaxControlMessageBytes returned ErrMessageTooLarge: %v", err)
			}
			over := make([]byte, MaxControlMessageBytes+1)
			if err := tc.fn(over); !errors.Is(err, ErrMessageTooLarge) {
				t.Fatalf("at MaxControlMessageBytes+1 err = %v, want ErrMessageTooLarge", err)
			}
		})
	}
}

// TestAB04_LimitNetmapDeltaWireSizeBoundary verifies the exact MaxSerializedDeltaBytes
// gate on NetmapEnvelope delta payloads (ADR-046, AB-04).
func TestAB04_LimitNetmapDeltaWireSizeBoundary(t *testing.T) {
	build := func(payloadLen int) []byte {
		var raw []byte
		raw = protowire.AppendTag(raw, 11, protowire.BytesType)
		raw = protowire.AppendBytes(raw, make([]byte, payloadLen))
		return raw
	}
	if _, err := DecodeNetmapEnvelope(build(MaxSerializedDeltaBytes)); errors.Is(err, ErrDeltaTooLarge) {
		t.Fatalf("delta payload at MaxSerializedDeltaBytes returned ErrDeltaTooLarge: %v", err)
	}
	if _, err := DecodeNetmapEnvelope(build(MaxSerializedDeltaBytes + 1)); !errors.Is(err, ErrDeltaTooLarge) {
		t.Fatalf("delta payload at MaxSerializedDeltaBytes+1 did not return ErrDeltaTooLarge: %v", err)
	}
}

// TestAB04_LimitDeltaAndGrantCollectionBounds checks exact limit and limit+1 for
// MaxPeersPerView (delta upsert/remove), MaxInboundGrantsPerView (snapshot and
// delta filter_update), MaxAddressesPerNode, and MaxSourceIPsPerGrant (ADR-046, AB-04).
func TestAB04_LimitDeltaAndGrantCollectionBounds(t *testing.T) {
	makePeer := func(i int) *controlv1.PeerView {
		id := fmt.Sprintf("33333333-3333-4333-8333-%012x", i+1)
		return &controlv1.PeerView{
			NodeId:         id,
			NodePublicKey:  bytes.Repeat([]byte{0x02}, WireGuardPublicKeySize),
			AllowedIps:     []string{"100.64.0.2/32"},
			LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
		}
	}
	makeGrant := func(i int) *controlv1.InboundEchoGrant {
		return &controlv1.InboundEchoGrant{
			GrantId:      fmt.Sprintf("grant-%02d", i+1),
			SourceNodeId: testPeerUUID,
			SourceIps:    []string{"100.64.0.2/32"},
		}
	}
	makeDelta := func(d *controlv1.NetmapDelta) *controlv1.NetmapEnvelope {
		return &controlv1.NetmapEnvelope{
			ProtocolMajor:   1,
			ProtocolMinor:   0,
			NetworkId:       testNetworkUUID,
			RecipientNodeId: testNodeUUID,
			HistoryEpoch:    1,
			Seq:             2,
			BaseSeq:         1,
			PolicyRevision:  2,
			Payload:         &controlv1.NetmapEnvelope_Delta{Delta: d},
		}
	}
	makeSnap := func(grants []*controlv1.InboundEchoGrant, addrs []string) *controlv1.NetmapEnvelope {
		return &controlv1.NetmapEnvelope{
			ProtocolMajor:   1,
			ProtocolMinor:   0,
			NetworkId:       testNetworkUUID,
			RecipientNodeId: testNodeUUID,
			HistoryEpoch:    1,
			Seq:             1,
			PolicyRevision:  1,
			Payload: &controlv1.NetmapEnvelope_Snapshot{
				Snapshot: &controlv1.NetmapSnapshot{
					Self: &controlv1.SelfNode{
						NodeId:         testNodeUUID,
						NetworkId:      testNetworkUUID,
						LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
						NodePublicKey:  bytes.Repeat([]byte{0x01}, WireGuardPublicKeySize),
						Addresses:      addrs,
					},
					InboundGrants: grants,
				},
			},
		}
	}

	// Delta UpsertPeers: MaxPeersPerView vs +1.
	for _, n := range []int{MaxPeersPerView, MaxPeersPerView + 1} {
		peers := make([]*controlv1.PeerView, n)
		for i := range peers {
			peers[i] = makePeer(i)
		}
		_, err := DecodeNetmapEnvelope(mustMarshal(t, makeDelta(&controlv1.NetmapDelta{UpsertPeers: peers})))
		if n == MaxPeersPerView && err != nil {
			t.Fatalf("delta upsert_peers=%d rejected: %v", n, err)
		}
		if n > MaxPeersPerView && !errors.Is(err, ErrCollectionLimit) {
			t.Fatalf("delta upsert_peers=%d err = %v, want ErrCollectionLimit", n, err)
		}
	}

	// Delta RemovePeerIds: MaxPeersPerView vs +1.
	for _, n := range []int{MaxPeersPerView, MaxPeersPerView + 1} {
		ids := make([]string, n)
		for i := range ids {
			ids[i] = fmt.Sprintf("33333333-3333-4333-8333-%012x", i+1)
		}
		_, err := DecodeNetmapEnvelope(mustMarshal(t, makeDelta(&controlv1.NetmapDelta{RemovePeerIds: ids})))
		if n == MaxPeersPerView && err != nil {
			t.Fatalf("delta remove_peer_ids=%d rejected: %v", n, err)
		}
		if n > MaxPeersPerView && !errors.Is(err, ErrCollectionLimit) {
			t.Fatalf("delta remove_peer_ids=%d err = %v, want ErrCollectionLimit", n, err)
		}
	}

	// Snapshot InboundGrants and Delta FilterUpdate.Grants: MaxInboundGrantsPerView vs +1.
	for _, n := range []int{MaxInboundGrantsPerView, MaxInboundGrantsPerView + 1} {
		grants := make([]*controlv1.InboundEchoGrant, n)
		for i := range grants {
			grants[i] = makeGrant(i)
		}
		_, snapErr := DecodeNetmapEnvelope(mustMarshal(t, makeSnap(grants, []string{"100.64.0.1/32"})))
		_, deltaErr := DecodeNetmapEnvelope(mustMarshal(t, makeDelta(&controlv1.NetmapDelta{
			FilterUpdate: &controlv1.InboundFilterUpdate{ReplaceAll: true, Grants: grants},
		})))
		if n == MaxInboundGrantsPerView {
			if snapErr != nil {
				t.Fatalf("snapshot inbound_grants=%d rejected: %v", n, snapErr)
			}
			if deltaErr != nil {
				t.Fatalf("delta filter_update.grants=%d rejected: %v", n, deltaErr)
			}
		} else {
			if !errors.Is(snapErr, ErrCollectionLimit) {
				t.Fatalf("snapshot inbound_grants=%d err = %v, want ErrCollectionLimit", n, snapErr)
			}
			if !errors.Is(deltaErr, ErrCollectionLimit) {
				t.Fatalf("delta filter_update.grants=%d err = %v, want ErrCollectionLimit", n, deltaErr)
			}
		}
	}

	// SelfNode Addresses: MaxAddressesPerNode vs +1.
	_, err := DecodeNetmapEnvelope(mustMarshal(t, makeSnap(nil, []string{"100.64.0.1/32", "fd12::1/128"})))
	if err != nil {
		t.Fatalf("self addresses=%d rejected: %v", MaxAddressesPerNode, err)
	}
	_, err = DecodeNetmapEnvelope(mustMarshal(t, makeSnap(nil, []string{"100.64.0.1/32", "fd12::1/128", "100.64.0.3/32"})))
	if !errors.Is(err, ErrCollectionLimit) {
		t.Fatalf("self addresses=%d err = %v, want ErrCollectionLimit", MaxAddressesPerNode+1, err)
	}

	// InboundEchoGrant SourceIps: MaxSourceIPsPerGrant vs +1.
	okGrant := &controlv1.InboundEchoGrant{
		GrantId:      testGrantUUID,
		SourceNodeId: testPeerUUID,
		SourceIps:    []string{"100.64.0.2/32", "fd12::2/128"},
	}
	if _, err := DecodeNetmapEnvelope(mustMarshal(t, makeSnap([]*controlv1.InboundEchoGrant{okGrant}, []string{"100.64.0.1/32"}))); err != nil {
		t.Fatalf("grant source_ips=%d rejected: %v", MaxSourceIPsPerGrant, err)
	}
	overGrant := &controlv1.InboundEchoGrant{
		GrantId:      testGrantUUID,
		SourceNodeId: testPeerUUID,
		SourceIps:    []string{"100.64.0.2/32", "fd12::2/128", "100.64.0.3/32"},
	}
	if _, err := DecodeNetmapEnvelope(mustMarshal(t, makeSnap([]*controlv1.InboundEchoGrant{overGrant}, []string{"100.64.0.1/32"}))); !errors.Is(err, ErrCollectionLimit) {
		t.Fatalf("grant source_ips=%d err = %v, want ErrCollectionLimit", MaxSourceIPsPerGrant+1, err)
	}

	// InboundEchoGrant GrantId: MaxGrantIDBytes vs +1.
	idGrant := func(n int) *controlv1.InboundEchoGrant {
		return &controlv1.InboundEchoGrant{
			GrantId:      strings.Repeat("g", n),
			SourceNodeId: testPeerUUID,
			SourceIps:    []string{"100.64.0.2/32"},
		}
	}
	if _, err := DecodeNetmapEnvelope(mustMarshal(t, makeSnap([]*controlv1.InboundEchoGrant{idGrant(MaxGrantIDBytes)}, []string{"100.64.0.1/32"}))); err != nil {
		t.Fatalf("grant_id len=%d rejected: %v", MaxGrantIDBytes, err)
	}
	if _, err := DecodeNetmapEnvelope(mustMarshal(t, makeSnap([]*controlv1.InboundEchoGrant{idGrant(MaxGrantIDBytes + 1)}, []string{"100.64.0.1/32"}))); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("grant_id len=%d err = %v, want ErrMessageTooLarge", MaxGrantIDBytes+1, err)
	}
}

// TestAB04_LimitEnrollFieldByteBounds verifies MaxClientOpIDBytes and MaxPreAuthKeyWireBytes
// at exact limit and limit+1 through DecodeAgentMessage (ADR-061, ADR-072, AB-04).
func TestAB04_LimitEnrollFieldByteBounds(t *testing.T) {
	key, err := preauthkey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	base := func(preauth []byte, opID []byte) *controlv1.AgentMessage {
		return &controlv1.AgentMessage{
			Payload: &controlv1.AgentMessage_Enroll{
				Enroll: &controlv1.EnrollRequest{
					Proof: &controlv1.ProveMachineChallengeRequest{
						AttemptId:        bytes.Repeat([]byte{0x11}, AttemptIDSize),
						MachinePublicKey: bytes.Repeat([]byte{0x22}, Ed25519PublicKeySize),
						Signature:        bytes.Repeat([]byte{0x33}, Ed25519SignatureSize),
						Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
						NetworkId:        testNetworkUUID,
						SelectedMajor:    1,
						SelectedMinor:    0,
					},
					PreauthKey:    preauth,
					NodePublicKey: bytes.Repeat([]byte{0x44}, WireGuardPublicKeySize),
					ClientOpId:    opID,
				},
			},
		}
	}

	if _, err := DecodeAgentMessage(mustMarshal(t, base([]byte(key.WireValue()), bytes.Repeat([]byte{0x55}, MaxClientOpIDBytes)))); err != nil {
		t.Fatalf("client_op_id len=%d rejected: %v", MaxClientOpIDBytes, err)
	}
	if _, err := DecodeAgentMessage(mustMarshal(t, base([]byte(key.WireValue()), bytes.Repeat([]byte{0x55}, MaxClientOpIDBytes+1)))); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("client_op_id len=%d err = %v, want ErrMessageTooLarge", MaxClientOpIDBytes+1, err)
	}

	// Synthetic oversized pre-auth values built from split prefix literal so secret scanners do not match.
	prefix := "zh" + "pa_"
	atLimitKey := []byte(prefix + strings.Repeat("A", MaxPreAuthKeyWireBytes-len(prefix)))
	if _, err := DecodeAgentMessage(mustMarshal(t, base(atLimitKey, []byte("op-1")))); !errors.Is(err, ErrInvalidField) {
		t.Fatalf("preauth_key len=%d err = %v, want ErrInvalidField (must pass prescan)", MaxPreAuthKeyWireBytes, err)
	}
	overLimitKey := []byte(prefix + strings.Repeat("A", MaxPreAuthKeyWireBytes+1-len(prefix)))
	if _, err := DecodeAgentMessage(mustMarshal(t, base(overLimitKey, []byte("op-1")))); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("preauth_key len=%d err = %v, want ErrMessageTooLarge (must fail prescan)", MaxPreAuthKeyWireBytes+1, err)
	}
}

// TestAB04_LimitCanonicalChallengeTranscriptByteBoundary verifies ParseChallengeTranscript
// accepts MaxCanonicalChallengeTranscriptBytes and rejects +1 (ADR-054, ADR-062, AB-04).
func TestAB04_LimitCanonicalChallengeTranscriptByteBoundary(t *testing.T) {
	raw, err := BuildChallengeTranscript(ChallengeTranscriptParams{
		ControllerID:  strings.Repeat("c", MaxControllerIDBytes),
		NetworkID:     testNetworkUUID,
		NodeID:        testNodeUUID,
		Operation:     controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
		SelectedMajor: SupportedProtocolMajor,
		SelectedMinor: SupportedProtocolMinor,
	})
	if err != nil {
		t.Fatalf("BuildChallengeTranscript max canonical failed: %v", err)
	}
	if len(raw) != MaxCanonicalChallengeTranscriptBytes {
		t.Fatalf("max canonical transcript len = %d, want %d", len(raw), MaxCanonicalChallengeTranscriptBytes)
	}
	if _, err := ParseChallengeTranscript(raw); err != nil {
		t.Fatalf("ParseChallengeTranscript at MaxCanonicalChallengeTranscriptBytes rejected: %v", err)
	}
	if _, err := ParseChallengeTranscript(make([]byte, MaxCanonicalChallengeTranscriptBytes+1)); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("ParseChallengeTranscript at +1 err = %v, want ErrMessageTooLarge", err)
	}
}
