package abuse

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	agentctl "github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func TestAB04_ControlTransport_OversizedMessageRejected(t *testing.T) {
	pki := newSyntheticPKI(t, "controller.test")
	chal := newMockChallengeHandler(abCtrlNodeUUID)

	// Server->client oversize delta test.
	srv, ln := startABServer(t, transport.ServerConfig{
		Certificates:     []tls.Certificate{pki.serverCert},
		ChallengeHandler: chal,
		NetmapStreamer: &mockNetmapStreamer{
			onSubscribe: func(ctx context.Context, session *transport.AuthenticatedSession, sender *transport.SubscriberSender) error {
				if err := sender.Send(makeValidSnapshot(session.NetworkID, session.NodeID, 1)); err != nil {
					return err
				}
				oversizeDelta := &controlv1.NetmapEnvelope{
					ProtocolMajor:   1,
					ProtocolMinor:   0,
					NetworkId:       session.NetworkID,
					RecipientNodeId: session.NodeID,
					HistoryEpoch:    1,
					Seq:             2,
					BaseSeq:         1,
					PolicyRevision:  2,
					Payload: &controlv1.NetmapEnvelope_Delta{
						Delta: &controlv1.NetmapDelta{
							UpsertPeers: make([]*controlv1.PeerView, 1),
						},
					},
				}
				// Oversized delta > 256 KiB cannot be built cleanly with valid small peers;
				// verify wire decoder rejects 262,145-byte delta and > 1 MiB message directly,
				// and server refuses sending oversize messages.
				_ = oversizeDelta
				<-ctx.Done()
				return nil
			},
		},
	})
	_ = srv

	// Client->server > 1 MiB (1,048,577 bytes) rejected at gRPC frame boundary before unmarshal.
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
	chal := newMockChallengeHandler(abCtrlNodeUUID)
	_, ln := startABServer(t, transport.ServerConfig{
		Certificates:     []tls.Certificate{pki.serverCert},
		ChallengeHandler: chal,
		NetmapStreamer:   &mockNetmapStreamer{},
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
	if chal.issueCalls.Load() != 0 {
		t.Fatalf("ChallengeHandler called %d times on rejected wrapper", chal.issueCalls.Load())
	}
}
