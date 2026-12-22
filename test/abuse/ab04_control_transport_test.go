package abuse

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"math/rand/v2"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	agentctl "github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/mem"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

type ab04CountingChallengeHandler struct {
	inner       *mockChallengeHandler
	enrollCalls atomic.Int64
}

func (c *ab04CountingChallengeHandler) IssueChallenge(ctx context.Context, in transport.IssueChallengeInput) (*controlv1.MachineChallenge, error) {
	return c.inner.IssueChallenge(ctx, in)
}

func (c *ab04CountingChallengeHandler) VerifyAndConsumeProof(ctx context.Context, in transport.VerifyProofInput, admit transport.ProofAdmissionGate) (*transport.AuthenticatedSession, error) {
	return c.inner.VerifyAndConsumeProof(ctx, in, admit)
}

func (c *ab04CountingChallengeHandler) VerifyAndEnroll(ctx context.Context, in transport.VerifyEnrollInput, admit transport.ProofAdmissionGate) (*transport.EnrollAuthResult, error) {
	c.enrollCalls.Add(1)
	return c.inner.VerifyAndEnroll(ctx, in, admit)
}

type ab04CountingNetmapStreamer struct {
	inner          *mockNetmapStreamer
	subscribeCalls atomic.Int64
}

func (s *ab04CountingNetmapStreamer) StreamNetmap(ctx context.Context, session *transport.AuthenticatedSession, req *controlv1.SubscribeNetmapRequest, sender *transport.SubscriberSender) error {
	s.subscribeCalls.Add(1)
	return s.inner.StreamNetmap(ctx, session, req, sender)
}

type ab04RawFrame []byte

// ab04RawBytesCodec sends raw bytes under the "proto" content subtype so tests
// can inject truncated or malformed protobuf frames onto a live gRPC stream.
type ab04RawBytesCodec struct{}

func (ab04RawBytesCodec) Name() string { return "proto" }

func (ab04RawBytesCodec) Marshal(v any) (mem.BufferSlice, error) {
	frame, ok := v.(ab04RawFrame)
	if !ok {
		return nil, errors.New("ab04RawBytesCodec: expected ab04RawFrame")
	}
	return mem.BufferSlice{mem.SliceBuffer(append([]byte(nil), frame...))}, nil
}

func (ab04RawBytesCodec) Unmarshal(data mem.BufferSlice, v any) error {
	dst, ok := v.(*ab04RawFrame)
	if !ok {
		return errors.New("ab04RawBytesCodec: expected *ab04RawFrame")
	}
	*dst = data.Materialize()
	return nil
}

func waitForAB04ZeroActiveStreams(t *testing.T, srv *transport.Server) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if snap := srv.Admission().Snapshot(); snap.ActiveStreams == 0 && snap.ActiveHelloHandlers == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	snap := srv.Admission().Snapshot()
	t.Fatalf("admitted stream state leaked after refusal: ActiveStreams=%d ActiveHelloHandlers=%d", snap.ActiveStreams, snap.ActiveHelloHandlers)
}

func assertNoAB04ServerState(t *testing.T, srv *transport.Server, chal *ab04CountingChallengeHandler, streamer *ab04CountingNetmapStreamer) {
	t.Helper()
	if got := chal.inner.issueCalls.Load(); got != 0 {
		t.Fatalf("ChallengeHandler.IssueChallenge called %d times, want 0", got)
	}
	if got := chal.inner.verifyCalls.Load(); got != 0 {
		t.Fatalf("ChallengeHandler.VerifyAndConsumeProof called %d times, want 0", got)
	}
	if got := chal.enrollCalls.Load(); got != 0 {
		t.Fatalf("ChallengeHandler.VerifyAndEnroll called %d times, want 0", got)
	}
	if got := streamer.subscribeCalls.Load(); got != 0 {
		t.Fatalf("NetmapStreamer.StreamNetmap called %d times, want 0", got)
	}
	waitForAB04ZeroActiveStreams(t, srv)
}

func makeAB04OversizeDelta(netID, nodeID string, payloadBytes int) *controlv1.NetmapEnvelope {
	// Pad remove_peer_ids past the wire limit so ValidateNetmapEnvelope rejects
	// by serialized size before per-field validation (ADR-046, AB-04).
	return &controlv1.NetmapEnvelope{
		ProtocolMajor:   1,
		ProtocolMinor:   0,
		NetworkId:       netID,
		RecipientNodeId: nodeID,
		HistoryEpoch:    1,
		Seq:             2,
		BaseSeq:         1,
		PolicyRevision:  2,
		Payload: &controlv1.NetmapEnvelope_Delta{
			Delta: &controlv1.NetmapDelta{
				RemovePeerIds: []string{strings.Repeat("a", payloadBytes)},
			},
		},
	}
}

func TestAB04_ControlTransport_OversizedMessageRejected(t *testing.T) {
	pki := newSyntheticPKI(t, "controller.test")

	// Server->client: SubscriberSender must refuse oversized deltas (> 256 KiB)
	// and oversized messages (> 1 MiB), cancel streamCtx, close the stream with
	// codes.Internal ("control stream failed") per publicStreamError (AB-21),
	// and never deliver the oversized envelope to the client (ADR-046, AB-04).
	cases := []struct {
		name        string
		build       func(netID, nodeID string) *controlv1.NetmapEnvelope
		wantSendErr error
	}{
		{
			name: "delta_over_max_serialized_delta",
			build: func(netID, nodeID string) *controlv1.NetmapEnvelope {
				env := makeAB04OversizeDelta(netID, nodeID, controlproto.MaxSerializedDeltaBytes+1)
				if sz := proto.Size(env); sz <= controlproto.MaxSerializedDeltaBytes || sz > controlproto.MaxControlMessageBytes {
					t.Fatalf("oversize delta size = %d, want (%d, %d]", sz, controlproto.MaxSerializedDeltaBytes, controlproto.MaxControlMessageBytes)
				}
				return env
			},
			wantSendErr: controlproto.ErrDeltaTooLarge,
		},
		{
			name: "snapshot_over_max_control_message",
			build: func(netID, nodeID string) *controlv1.NetmapEnvelope {
				env := makeValidSnapshot(netID, nodeID, 2)
				env.GetSnapshot().Self.Addresses = []string{strings.Repeat("1", controlproto.MaxControlMessageBytes+1)}
				if sz := proto.Size(env); sz <= controlproto.MaxControlMessageBytes {
					t.Fatalf("oversize snapshot size = %d, want > %d", sz, controlproto.MaxControlMessageBytes)
				}
				return env
			},
			wantSendErr: controlproto.ErrMessageTooLarge,
		},
		{
			name: "delta_over_max_control_message",
			build: func(netID, nodeID string) *controlv1.NetmapEnvelope {
				env := makeAB04OversizeDelta(netID, nodeID, controlproto.MaxControlMessageBytes+1)
				if sz := proto.Size(env); sz <= controlproto.MaxControlMessageBytes {
					t.Fatalf("oversize delta message size = %d, want > %d", sz, controlproto.MaxControlMessageBytes)
				}
				return env
			},
			wantSendErr: controlproto.ErrMessageTooLarge,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			chal := &ab04CountingChallengeHandler{inner: newMockChallengeHandler(abCtrlNodeUUID)}
			snapReceived := make(chan struct{})
			sendDone := make(chan struct{})
			var sendErr error
			var streamCtxErr error

			streamer := &ab04CountingNetmapStreamer{
				inner: &mockNetmapStreamer{
					onSubscribe: func(ctx context.Context, session *transport.AuthenticatedSession, sender *transport.SubscriberSender) error {
						if err := sender.Send(makeValidSnapshot(session.NetworkID, session.NodeID, 1)); err != nil {
							return err
						}
						// Wait until the client observes snapshot seq=1 so the
						// oversized Send cancellation cannot race ahead of it.
						select {
						case <-snapReceived:
						case <-ctx.Done():
							return ctx.Err()
						}
						sendErr = sender.Send(tc.build(session.NetworkID, session.NodeID))
						streamCtxErr = ctx.Err()
						close(sendDone)
						return sendErr
					},
				},
			}
			srv, ln := startABServer(t, transport.ServerConfig{
				Certificates:     []tls.Certificate{pki.serverCert},
				ChallengeHandler: chal,
				NetmapStreamer:   streamer,
			})

			// Use rawCC (4 MiB recv limit, no BoundedCodec) so a server bug
			// sending the oversized envelope is not masked client-side.
			rawCC := mustRawGRPCConnectClient(t, ln.Addr().String(), pki.caPool, "controller.test")
			client := controlv1.NewControlServiceClient(rawCC)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			stream, err := client.Connect(ctx)
			if err != nil {
				t.Fatal(err)
			}

			auth := newMockAgentAuth(t, abCtrlNetUUID, abCtrlNodeUUID)
			authenticateRawStream(t, stream, auth)
			if err := stream.Send(&controlv1.AgentMessage{
				Payload: &controlv1.AgentMessage_NetmapRequest{
					NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 0},
				},
			}); err != nil {
				t.Fatal(err)
			}

			snapMsg, err := stream.Recv()
			if err != nil {
				t.Fatalf("receive initial snapshot: %v", err)
			}
			if gotSeq := snapMsg.GetNetmap().GetSeq(); gotSeq != 1 {
				t.Fatalf("initial snapshot seq = %d, want 1", gotSeq)
			}
			close(snapReceived)

			// Oversized envelope must not be delivered; server returns redacted Internal status.
			msg, recvErr := stream.Recv()
			if recvErr == nil {
				t.Fatalf("client unexpectedly received message after oversized send: %v", msg)
			}
			if msg != nil {
				t.Fatalf("client received non-nil message alongside error %v", recvErr)
			}
			st := status.Convert(recvErr)
			if st.Code() != codes.Internal || st.Message() != "control stream failed" {
				t.Fatalf("client recv status = (%v, %q), want (%v, %q)", st.Code(), st.Message(), codes.Internal, "control stream failed")
			}

			select {
			case <-sendDone:
			case <-ctx.Done():
				t.Fatalf("timed out waiting for server send result: %v", ctx.Err())
			}
			if !errors.Is(sendErr, tc.wantSendErr) {
				t.Fatalf("SubscriberSender.Send err = %v, want %v", sendErr, tc.wantSendErr)
			}
			if !errors.Is(streamCtxErr, context.Canceled) {
				t.Fatalf("streamCtx.Err() after oversized Send = %v, want context.Canceled", streamCtxErr)
			}
			if got := chal.enrollCalls.Load(); got != 0 {
				t.Fatalf("VerifyAndEnroll called %d times, want 0", got)
			}
			if got := streamer.subscribeCalls.Load(); got != 1 {
				t.Fatalf("StreamNetmap called %d times, want 1", got)
			}
			waitForAB04ZeroActiveStreams(t, srv)
		})
	}

	// Client->server > 1 MiB (1,048,577 bytes) rejected at gRPC frame boundary before unmarshal.
	chal := &ab04CountingChallengeHandler{inner: newMockChallengeHandler(abCtrlNodeUUID)}
	streamer := &ab04CountingNetmapStreamer{inner: &mockNetmapStreamer{}}
	srv, ln := startABServer(t, transport.ServerConfig{
		Certificates:     []tls.Certificate{pki.serverCert},
		ChallengeHandler: chal,
		NetmapStreamer:   streamer,
	})
	rawCC := mustRawGRPCConnectClient(t, ln.Addr().String(), pki.caPool, "controller.test")
	client := controlv1.NewControlServiceClient(rawCC)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	hugeHello := &controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Enroll{
			Enroll: &controlv1.EnrollRequest{
				ClientOpId: make([]byte, controlproto.MaxControlMessageBytes+1),
			},
		},
	}
	if err := stream.Send(hugeHello); err == nil {
		if _, recvErr := stream.Recv(); recvErr == nil {
			t.Fatal("oversized 1,048,577-byte message was accepted by server")
		}
	}
	assertNoAB04ServerState(t, srv, chal, streamer)

	// Verify exact 1 MiB + 1 byte and 256 KiB + 1 byte rejection at protocol decoders.
	overMsg := make([]byte, controlproto.MaxControlMessageBytes+1)
	if _, err := controlproto.DecodeAgentMessage(overMsg); !errors.Is(err, controlproto.ErrMessageTooLarge) {
		t.Fatalf("DecodeAgentMessage(1MiB+1) = %v, want ErrMessageTooLarge", err)
	}
	if _, err := controlproto.DecodeControllerMessage(overMsg); !errors.Is(err, controlproto.ErrMessageTooLarge) {
		t.Fatalf("DecodeControllerMessage(1MiB+1) = %v, want ErrMessageTooLarge", err)
	}

	var overDelta []byte
	overDelta = protowire.AppendTag(overDelta, 11, protowire.BytesType)
	overDelta = protowire.AppendBytes(overDelta, make([]byte, controlproto.MaxSerializedDeltaBytes+1))
	if _, err := controlproto.DecodeNetmapEnvelope(overDelta); !errors.Is(err, controlproto.ErrDeltaTooLarge) {
		t.Fatalf("DecodeNetmapEnvelope(256KiB+1 delta) = %v, want ErrDeltaTooLarge", err)
	}
}

func TestAB04_ControlTransport_CollectionLimitsEnforced(t *testing.T) {
	// 50 peers (> 49 initial value) must be rejected before allocation.
	env := makeValidSnapshot(abCtrlNetUUID, abCtrlNodeUUID, 1)
	for i := 0; i < controlproto.MaxPeersPerView+1; i++ {
		env.GetSnapshot().Peers = append(env.GetSnapshot().Peers, &controlv1.PeerView{
			NodeId:         abCtrlPeerUUID,
			NodePublicKey:  bytes.Repeat([]byte{0x02}, 32),
			AllowedIps:     []string{"100.64.0.2/32"},
			LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
		})
	}
	raw, err := proto.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := controlproto.DecodeNetmapEnvelope(raw); !errors.Is(err, controlproto.ErrCollectionLimit) {
		t.Fatalf("50 peers DecodeNetmapEnvelope err = %v, want ErrCollectionLimit", err)
	}

	// Oversized string/bytes fields rejected at pre-scan.
	badCIDR := makeValidSnapshot(abCtrlNetUUID, abCtrlNodeUUID, 1)
	badCIDR.GetSnapshot().Self.Addresses = []string{strings.Repeat("1", controlproto.MaxCIDRStringBytes+1)}
	rawBadCIDR, _ := proto.Marshal(badCIDR)
	if _, err := controlproto.DecodeNetmapEnvelope(rawBadCIDR); err == nil {
		t.Fatal("oversized address string accepted")
	}

	// Oversized proxy config and HTTP CONNECT response rejected before unbounded read.
	if _, err := agentctl.ParseProxyConfig(make([]byte, 32<<10), nil); err == nil {
		t.Fatal("oversized proxy config accepted")
	}
	hugeHTTP := "HTTP/1.1 200 OK\r\n" + strings.Repeat("X-Header: value\r\n", 1500) + "\r\n"
	if err := agentctl.ParseHTTPConnectResponse(strings.NewReader(hugeHTTP)); err == nil {
		t.Fatal("oversized HTTP CONNECT response accepted")
	}
}

func TestAB04_ControlTransport_MalformedTruncatedAndFuzzed(t *testing.T) {
	// Truncated, invalid wire type, group tag, deeply nested, invalid UTF-8.
	badInputs := [][]byte{
		{},
		{0x08},             // truncated varint
		{0x0a, 0x10, 0x01}, // truncated length-delimited
		{0x0b},             // deprecated start-group wire type
		{0x0c},             // deprecated end-group wire type
	}
	for _, b := range badInputs {
		if _, err := controlproto.DecodeAgentMessage(b); err == nil {
			t.Fatalf("DecodeAgentMessage accepted malformed bytes %x", b)
		}
		if _, err := controlproto.DecodeControllerMessage(b); err == nil {
			t.Fatalf("DecodeControllerMessage accepted malformed bytes %x", b)
		}
		if _, err := controlproto.DecodeNetmapEnvelope(b); err == nil {
			t.Fatalf("DecodeNetmapEnvelope accepted malformed bytes %x", b)
		}
	}

	// Invalid UTF-8 in controller_id.
	badChal := &controlv1.ControllerMessage{
		Payload: &controlv1.ControllerMessage_Challenge{
			Challenge: &controlv1.MachineChallenge{
				Nonce:               make([]byte, 32),
				AttemptId:           make([]byte, 16),
				ControllerBootEpoch: make([]byte, 16),
				ControllerId:        "\xff\xfe",
				SelectedMajor:       1,
				SelectedMinor:       0,
			},
		},
	}
	rawBadChal, _ := proto.Marshal(badChal)
	if _, err := controlproto.DecodeControllerMessage(rawBadChal); err == nil {
		t.Fatal("invalid UTF-8 controller_id accepted")
	}

	// Deterministic mutation loop (fixed seed, >= 2000 cases) over valid seeds
	// to verify decoders never panic and never return a message violating invariants (AB-04).
	agentSeeds := [][]byte{
		mustMarshalAB04(t, &controlv1.AgentMessage{
			Payload: &controlv1.AgentMessage_Hello{
				Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 0},
			},
		}),
		mustMarshalAB04(t, &controlv1.AgentMessage{
			Payload: &controlv1.AgentMessage_ChallengeRequest{
				ChallengeRequest: &controlv1.IssueMachineChallengeRequest{
					MachinePublicKey: bytes.Repeat([]byte{0x01}, controlproto.Ed25519PublicKeySize),
					Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
					NetworkId:        abCtrlNetUUID,
					NodeId:           abCtrlNodeUUID,
				},
			},
		}),
		mustMarshalAB04(t, &controlv1.AgentMessage{
			Payload: &controlv1.AgentMessage_NetmapRequest{
				NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 0},
			},
		}),
	}
	ctrlSeeds := [][]byte{
		mustMarshalAB04(t, &controlv1.ControllerMessage{
			Payload: &controlv1.ControllerMessage_Challenge{
				Challenge: &controlv1.MachineChallenge{
					Nonce:               bytes.Repeat([]byte{0x02}, controlproto.NonceSize),
					AttemptId:           bytes.Repeat([]byte{0x03}, controlproto.AttemptIDSize),
					ControllerBootEpoch: bytes.Repeat([]byte{0x04}, controlproto.BootEpochSize),
					ControllerId:        "controller.test",
					SelectedMajor:       1,
					SelectedMinor:       0,
				},
			},
		}),
		mustMarshalAB04(t, &controlv1.ControllerMessage{
			Payload: &controlv1.ControllerMessage_Netmap{
				Netmap: makeValidSnapshot(abCtrlNetUUID, abCtrlNodeUUID, 1),
			},
		}),
		mustMarshalAB04(t, &controlv1.ControllerMessage{
			Payload: &controlv1.ControllerMessage_Keepalive{
				Keepalive: &controlv1.Keepalive{},
			},
		}),
	}
	envSeeds := [][]byte{
		mustMarshalAB04(t, makeValidSnapshot(abCtrlNetUUID, abCtrlNodeUUID, 1)),
		mustMarshalAB04(t, &controlv1.NetmapEnvelope{
			ProtocolMajor:   1,
			ProtocolMinor:   0,
			NetworkId:       abCtrlNetUUID,
			RecipientNodeId: abCtrlNodeUUID,
			HistoryEpoch:    1,
			Seq:             2,
			BaseSeq:         1,
			PolicyRevision:  2,
			Payload: &controlv1.NetmapEnvelope_Delta{
				Delta: &controlv1.NetmapDelta{RemovePeerIds: []string{abCtrlPeerUUID}},
			},
		}),
	}

	// Strict truncation of any valid wire encoding must fail closed.
	for _, s := range agentSeeds {
		for k := 0; k < len(s); k++ {
			if _, err := controlproto.DecodeAgentMessage(s[:k]); err == nil {
				t.Fatalf("DecodeAgentMessage accepted truncated prefix len %d/%d", k, len(s))
			}
		}
	}
	for _, s := range ctrlSeeds {
		for k := 0; k < len(s); k++ {
			if _, err := controlproto.DecodeControllerMessage(s[:k]); err == nil {
				t.Fatalf("DecodeControllerMessage accepted truncated prefix len %d/%d", k, len(s))
			}
		}
	}
	for _, s := range envSeeds {
		for k := 0; k < len(s); k++ {
			if _, err := controlproto.DecodeNetmapEnvelope(s[:k]); err == nil {
				t.Fatalf("DecodeNetmapEnvelope accepted truncated prefix len %d/%d", k, len(s))
			}
		}
	}

	// Fixed seed keeps mutation runs reproducible across -count=10.
	rng := rand.New(rand.NewPCG(0xab04, 0xc201))
	allSeeds := append(append(append([][]byte(nil), agentSeeds...), ctrlSeeds...), envSeeds...)
	const iterations = 2500
	for i := 0; i < iterations; i++ {
		mut := mutateAB04Wire(rng, allSeeds[rng.IntN(len(allSeeds))])

		if msg, err := controlproto.DecodeAgentMessage(mut); err == nil {
			if vErr := controlproto.ValidateAgentMessage(msg); vErr != nil {
				t.Fatalf("iter %d: decoded AgentMessage failed ValidateAgentMessage: %v", i, vErr)
			}
			if msg.GetPayload() == nil || proto.Size(msg) > controlproto.MaxControlMessageBytes {
				t.Fatalf("iter %d: decoded AgentMessage broke wrapper/size invariant", i)
			}
		}
		if msg, err := controlproto.DecodeControllerMessage(mut); err == nil {
			if vErr := controlproto.ValidateControllerMessage(msg); vErr != nil {
				t.Fatalf("iter %d: decoded ControllerMessage failed ValidateControllerMessage: %v", i, vErr)
			}
			if msg.GetPayload() == nil || proto.Size(msg) > controlproto.MaxControlMessageBytes {
				t.Fatalf("iter %d: decoded ControllerMessage broke wrapper/size invariant", i)
			}
		}
		if env, err := controlproto.DecodeNetmapEnvelope(mut); err == nil {
			if vErr := controlproto.ValidateNetmapEnvelope(env); vErr != nil {
				t.Fatalf("iter %d: decoded NetmapEnvelope failed ValidateNetmapEnvelope: %v", i, vErr)
			}
			if env.GetPayload() == nil || env.GetSeq() == 0 {
				t.Fatalf("iter %d: decoded NetmapEnvelope broke payload/seq invariant", i)
			}
			if env.GetDelta() != nil && proto.Size(env) > controlproto.MaxSerializedDeltaBytes {
				t.Fatalf("iter %d: decoded delta exceeded MaxSerializedDeltaBytes: %d", i, proto.Size(env))
			}
		}
	}
}

func mustMarshalAB04(t *testing.T, msg proto.Message) []byte {
	t.Helper()
	raw, err := proto.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func mutateAB04Wire(rng *rand.Rand, seed []byte) []byte {
	out := append([]byte(nil), seed...)
	switch rng.IntN(7) {
	case 0: // truncate
		if len(out) > 0 {
			out = out[:rng.IntN(len(out))]
		}
	case 1: // single bit flip
		if len(out) > 0 {
			pos := rng.IntN(len(out))
			out[pos] ^= 1 << uint(rng.IntN(8))
		}
	case 2: // overwrite byte
		if len(out) > 0 {
			out[rng.IntN(len(out))] = byte(rng.IntN(256))
		}
	case 3: // delete slice
		if len(out) > 1 {
			start := rng.IntN(len(out))
			end := start + 1 + rng.IntN(len(out)-start)
			out = append(out[:start], out[end:]...)
		}
	case 4: // insert random bytes
		pos := rng.IntN(len(out) + 1)
		ins := make([]byte, 1+rng.IntN(8))
		for i := range ins {
			ins[i] = byte(rng.IntN(256))
		}
		out = append(out[:pos], append(ins, out[pos:]...)...)
	case 5: // append unknown field or deprecated group tag
		if rng.IntN(2) == 0 {
			out = protowire.AppendTag(out, 15, protowire.BytesType)
			out = protowire.AppendBytes(out, []byte{byte(rng.IntN(256))})
		} else {
			out = append(out, 0x0b, 0x0c)
		}
	case 6: // fresh random bytes
		n := rng.IntN(256)
		out = make([]byte, n)
		for i := range out {
			out[i] = byte(rng.IntN(256))
		}
	}
	return out
}

func TestAB04_ControlTransport_HelloChallengeAdmissionBeforeParse(t *testing.T) {
	clk := newTestFakeClock()
	adm := transport.NewAdmissionController(clk.Now)

	srcA := netip.MustParseAddr("198.51.100.10")
	srcB := netip.MustParseAddr("198.51.100.11")

	// Source burst 40 at 20/s: 40 admitted, 41st rejected without reaching parser.
	for i := 0; i < int(transport.HelloChallengeBurstPerSource); i++ {
		rel, err := adm.AdmitHelloChallenge(srcA, true)
		if err != nil {
			t.Fatalf("AdmitHelloChallenge srcA #%d failed: %v", i, err)
		}
		rel()
	}
	if _, err := adm.AdmitHelloChallenge(srcA, true); !errors.Is(err, transport.ErrAdmissionExhausted) {
		t.Fatalf("41st srcA hello/challenge err = %v, want ErrAdmissionExhausted", err)
	}
	// Refill after 1 second admits 20 more.
	clk.Advance(1 * time.Second)
	for i := 0; i < int(transport.HelloChallengePerSourcePerSec); i++ {
		rel, err := adm.AdmitHelloChallenge(srcA, true)
		if err != nil {
			t.Fatalf("refilled AdmitHelloChallenge #%d failed: %v", i, err)
		}
		rel()
	}

	// Global burst 400 across multiple sources, 401st rejected.
	clk.Advance(30 * time.Second)
	for i := 0; i < int(transport.HelloChallengeGlobalBurst); i++ {
		addr := netip.AddrFrom4([4]byte{192, 0, 2, byte(i % 250)})
		if i >= 250 {
			addr = netip.AddrFrom4([4]byte{198, 51, 100, byte(i - 250)})
		}
		rel, err := adm.AdmitHelloChallenge(addr, true)
		if err != nil {
			t.Fatalf("global hello #%d failed: %v", i, err)
		}
		rel()
	}
	if _, err := adm.AdmitHelloChallenge(srcB, true); !errors.Is(err, transport.ErrAdmissionExhausted) {
		t.Fatalf("401st global hello err = %v, want ErrAdmissionExhausted", err)
	}

	// Hold 64 handlers in flight; 65th rejected before parsing.
	clk.Advance(30 * time.Second)
	var held []func()
	for i := 0; i < transport.MaxHelloChallengeInFlight; i++ {
		addr := netip.AddrFrom4([4]byte{198, 51, 100, byte(10 + (i % 100))})
		rel, err := adm.AdmitHelloChallenge(addr, true)
		if err != nil {
			t.Fatalf("hold handler #%d failed: %v", i, err)
		}
		held = append(held, rel)
	}
	if _, err := adm.AdmitHelloChallenge(srcB, true); !errors.Is(err, transport.ErrAdmissionExhausted) {
		t.Fatalf("65th concurrent handler err = %v, want ErrAdmissionExhausted", err)
	}
	for _, r := range held {
		r()
	}

	// Known identity burst 10 at 5/s: 11th rejected before challenge issuance.
	var key [controlproto.Ed25519PublicKeySize]byte
	key[0] = 0x55
	for i := 0; i < int(transport.HelloChallengeIdentityBurst); i++ {
		if err := adm.AdmitChallengeIdentity(key); err != nil {
			t.Fatalf("AdmitChallengeIdentity #%d failed: %v", i, err)
		}
	}
	if err := adm.AdmitChallengeIdentity(key); !errors.Is(err, transport.ErrAdmissionExhausted) {
		t.Fatalf("11th identity challenge err = %v, want ErrAdmissionExhausted", err)
	}
}

func TestAB04_ControlStream_WrapperBounds(t *testing.T) {
	pki := newSyntheticPKI(t, "controller.test")
	chal := &ab04CountingChallengeHandler{inner: newMockChallengeHandler(abCtrlNodeUUID)}
	streamer := &ab04CountingNetmapStreamer{inner: &mockNetmapStreamer{}}
	srv, ln := startABServer(t, transport.ServerConfig{
		Certificates:     []tls.Certificate{pki.serverCert},
		ChallengeHandler: chal,
		NetmapStreamer:   streamer,
	})

	_, client := dialABControlClient(t, ln.Addr().String(), pki.caPool, "controller.test")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Empty outer wrapper must close stream without calling ChallengeHandler.
	stream, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Send using raw client because BoundedCodec rejects empty wrapper client-side too.
	rawCC := mustRawGRPCConnectClient(t, ln.Addr().String(), pki.caPool, "controller.test")
	rawStream, err := controlv1.NewControlServiceClient(rawCC).Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := rawStream.Send(&controlv1.AgentMessage{}); err == nil {
		_, recvErr := rawStream.Recv()
		if status.Code(recvErr) == codes.OK {
			t.Fatal("empty AgentMessage wrapper accepted by server")
		}
	}
	_ = stream.CloseSend()
	if _, err := stream.Recv(); err == nil {
		t.Fatal("half-closed stream without hello unexpectedly yielded a message")
	}
	assertNoAB04ServerState(t, srv, chal, streamer)

	// Malformed live wrapper and unexpected pre-hello messages must all fail closed
	// with zero challenge/enroll/netmap calls and no leaked admitted streams (AB-04).
	badWrapperCases := []struct {
		name string
		msg  *controlv1.AgentMessage
	}{
		{name: "empty_wrapper", msg: &controlv1.AgentMessage{}},
		{name: "nil_hello_oneof", msg: &controlv1.AgentMessage{Payload: &controlv1.AgentMessage_Hello{}}},
		{name: "unsupported_major_hello", msg: &controlv1.AgentMessage{
			Payload: &controlv1.AgentMessage_Hello{
				Hello: &controlv1.VersionHelloRequest{MinimumMajor: 2, MaximumMajor: 2, MinimumMinor: 0, MaximumMinor: 0},
			},
		}},
		{name: "enroll_before_hello", msg: &controlv1.AgentMessage{
			Payload: &controlv1.AgentMessage_Enroll{Enroll: &controlv1.EnrollRequest{ClientOpId: []byte("op")}},
		}},
		{name: "netmap_request_before_hello", msg: &controlv1.AgentMessage{
			Payload: &controlv1.AgentMessage_NetmapRequest{
				NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 0},
			},
		}},
	}
	for _, tc := range badWrapperCases {
		t.Run(tc.name, func(t *testing.T) {
			s, err := controlv1.NewControlServiceClient(rawCC).Connect(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Send(tc.msg); err == nil {
				if _, recvErr := s.Recv(); status.Code(recvErr) == codes.OK {
					t.Fatalf("%s accepted by server", tc.name)
				}
			}
			assertNoAB04ServerState(t, srv, chal, streamer)
		})
	}

	// Malformed raw wire frames injected over the live gRPC stream must fail in
	// BoundedCodec before reaching any handler or leaking a stream slot (AB-04).
	rawFrames := []struct {
		name  string
		bytes []byte
	}{
		{name: "empty_frame", bytes: nil},
		{name: "truncated_varint", bytes: []byte{0x08}},
		{name: "truncated_length_delimited", bytes: []byte{0x0a, 0x10, 0x01}},
		{name: "start_group_wire_type", bytes: []byte{0x0b}},
		{name: "end_group_wire_type", bytes: []byte{0x0c}},
		{name: "unknown_field", bytes: []byte{0x7a, 0x01, 0x41}},
	}
	desc := &grpc.StreamDesc{StreamName: "Connect", ServerStreams: true, ClientStreams: true}
	for _, tc := range rawFrames {
		t.Run("raw_"+tc.name, func(t *testing.T) {
			cs, err := rawCC.NewStream(ctx, desc, "/zedhub.control.v1.ControlService/Connect", grpc.ForceCodecV2(ab04RawBytesCodec{}))
			if err != nil {
				t.Fatal(err)
			}
			if err := cs.SendMsg(ab04RawFrame(tc.bytes)); err == nil {
				var reply ab04RawFrame
				recvErr := cs.RecvMsg(&reply)
				if recvErr == nil || errors.Is(recvErr, io.EOF) {
					t.Fatalf("raw frame %s was not rejected with gRPC error: %v", tc.name, recvErr)
				}
			}
			assertNoAB04ServerState(t, srv, chal, streamer)
		})
	}
}
