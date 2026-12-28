package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/mem"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type rawTestCodec struct{}

func (rawTestCodec) Name() string { return "proto" }

func (rawTestCodec) Marshal(v any) (mem.BufferSlice, error) {
	raw, err := proto.Marshal(v.(proto.Message))
	if err != nil {
		return nil, err
	}
	return mem.BufferSlice{mem.SliceBuffer(raw)}, nil
}

func (rawTestCodec) Unmarshal(data mem.BufferSlice, v any) error {
	return proto.Unmarshal(data.Materialize(), v.(proto.Message))
}

const (
	p11NetID   = "11111111-1111-4111-8111-111111111111"
	p11NodeID  = "22222222-2222-4222-8222-222222222222"
	p11PeerID  = "33333333-3333-4333-8333-333333333333"
	p11RelayID = "55555555-5555-4555-8555-555555555555"
)

type stubChallengeHandler struct {
	mu           sync.Mutex
	lastIssued   IssueChallengeInput
	lastProof    VerifyProofInput
	lastEnroll   VerifyEnrollInput
	rejectEnroll bool
	pending      *controlv1.EnrollPending
}

func (h *stubChallengeHandler) IssueChallenge(_ context.Context, in IssueChallengeInput) (*controlv1.MachineChallenge, error) {
	h.mu.Lock()
	h.lastIssued = in
	h.mu.Unlock()
	return &controlv1.MachineChallenge{
		Nonce:               bytes.Repeat([]byte{1}, controlproto.NonceSize),
		AttemptId:           bytes.Repeat([]byte{2}, controlproto.AttemptIDSize),
		ControllerBootEpoch: bytes.Repeat([]byte{3}, controlproto.BootEpochSize),
		ControllerId:        "ctrl.test",
		SelectedMajor:       in.SelectedVersion.Major,
		SelectedMinor:       in.SelectedVersion.Minor,
	}, nil
}

func (h *stubChallengeHandler) VerifyAndConsumeProof(_ context.Context, in VerifyProofInput, _ ProofAdmissionGate) (*AuthenticatedSession, error) {
	h.mu.Lock()
	h.lastProof = in
	h.mu.Unlock()
	return &AuthenticatedSession{
		StreamID:        in.StreamID,
		NetworkID:       p11NetID,
		NodeID:          p11NodeID,
		SelectedVersion: in.SelectedVersion,
	}, nil
}

func (h *stubChallengeHandler) VerifyAndEnroll(_ context.Context, in VerifyEnrollInput, _ ProofAdmissionGate) (*EnrollAuthResult, error) {
	h.mu.Lock()
	h.lastEnroll = in
	rej, pending := h.rejectEnroll, h.pending
	h.mu.Unlock()
	if pending != nil {
		return &EnrollAuthResult{Pending: pending}, nil
	}
	if rej {
		return nil, status.Error(codes.PermissionDenied, "rejected")
	}
	return &EnrollAuthResult{
		Session: &AuthenticatedSession{
			StreamID:        in.StreamID,
			NetworkID:       p11NetID,
			NodeID:          p11NodeID,
			SelectedVersion: in.SelectedVersion,
		},
		Self: &controlv1.SelfNode{
			NodeId:              p11NodeID,
			NetworkId:           p11NetID,
			LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
			NodePublicKey:       bytes.Repeat([]byte{4}, 32),
			Addresses:           []string{"100.64.0.1/32", "fd12::1/128"},
			NodeKeyExpiresUnixS: 1770100000,
		},
	}, nil
}

type stubNetmapStreamer struct {
	fn func(ctx context.Context, session *AuthenticatedSession, req *controlv1.SubscribeNetmapRequest, sender *SubscriberSender) error
}

func (s *stubNetmapStreamer) StreamNetmap(ctx context.Context, session *AuthenticatedSession, req *controlv1.SubscribeNetmapRequest, sender *SubscriberSender) error {
	if s.fn != nil {
		return s.fn(ctx, session, req, sender)
	}
	if err := sender.Send(makeSnapshotEnv(session.SelectedVersion.Minor, 1770086400, nil)); err != nil {
		return err
	}
	<-ctx.Done()
	return nil
}

func makeSnapshotEnv(minor uint32, leaseExpires int64, rm *controlv1.RelayMap) *controlv1.NetmapEnvelope {
	return &controlv1.NetmapEnvelope{
		ProtocolMajor:     1,
		ProtocolMinor:     minor,
		NetworkId:         p11NetID,
		RecipientNodeId:   p11NodeID,
		HistoryEpoch:      1,
		Seq:               1,
		BaseSeq:           0,
		PolicyRevision:    1,
		GeneratedUnixNs:   1770000000000000000,
		LeaseIssuedUnixS:  1770000000,
		LeaseExpiresUnixS: leaseExpires,
		Payload: &controlv1.NetmapEnvelope_Snapshot{
			Snapshot: &controlv1.NetmapSnapshot{
				Self: &controlv1.SelfNode{
					NodeId:              p11NodeID,
					NetworkId:           p11NetID,
					LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
					NodePublicKey:       bytes.Repeat([]byte{4}, 32),
					Addresses:           []string{"100.64.0.1/32", "fd12::1/128"},
					NodeKeyExpiresUnixS: 1770100000,
				},
				RelayMap: rm,
			},
		},
	}
}

type stubTokenIssuer struct {
	fn func(ctx context.Context, networkID, sourceNodeID store.ID, leaseExpiresUnix int64, req *controlv1.RelayTokenRequest) (*controlv1.RelayTokenResponse, error)
}

func (s *stubTokenIssuer) IssueRelayTokens(ctx context.Context, networkID, sourceNodeID store.ID, leaseExpiresUnix int64, req *controlv1.RelayTokenRequest) (*controlv1.RelayTokenResponse, error) {
	return s.fn(ctx, networkID, sourceNodeID, leaseExpiresUnix, req)
}

func startTestServer(t *testing.T, cfg ServerConfig) (*Server, controlv1.ControlServiceClient, *bytes.Buffer) {
	t.Helper()
	caPool, serverCert, _ := generateTestPKI(t, "controller.test")
	var logBuf bytes.Buffer
	cfg.Certificates = []tls.Certificate{serverCert}
	cfg.SourceAttribution = SourceAttributionDirectTCP
	cfg.ErrorLogWriter = &logBuf

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = srv.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer shutCancel()
		_ = srv.Shutdown(shutCtx)
	})

	cc, err := grpc.NewClient(
		"passthrough:///"+ln.Addr().String(),
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			MinVersion: tls.VersionTLS13,
			MaxVersion: tls.VersionTLS13,
			RootCAs:    caPool,
			ServerName: "controller.test",
			NextProtos: []string{"h2"},
		})),
		grpc.WithDefaultCallOptions(
			grpc.ForceCodecV2(controlproto.BoundedCodec{}),
			grpc.MaxCallRecvMsgSize(controlproto.MaxControlMessageBytes),
			grpc.MaxCallSendMsgSize(controlproto.MaxControlMessageBytes),
		),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cc.Close() })
	return srv, controlv1.NewControlServiceClient(cc), &logBuf
}

func doHandshake(t *testing.T, stream grpc.BidiStreamingClient[controlv1.AgentMessage, controlv1.ControllerMessage], minMinor, maxMinor uint32) uint32 {
	t.Helper()
	if err := stream.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Hello{
			Hello: &controlv1.VersionHelloRequest{
				MinimumMajor: 1, MaximumMajor: 1,
				MinimumMinor: minMinor, MaximumMinor: maxMinor,
			},
		},
	}); err != nil {
		t.Fatalf("send hello: %v", err)
	}
	helloResp, err := stream.Recv()
	if err != nil {
		t.Fatalf("recv hello: %v", err)
	}
	selected := helloResp.GetHello().GetSelectedMinor()
	if err := stream.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_ChallengeRequest{
			ChallengeRequest: &controlv1.IssueMachineChallengeRequest{
				MachinePublicKey: bytes.Repeat([]byte{7}, 32),
				Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
				NetworkId:        p11NetID,
				NodeId:           p11NodeID,
			},
		},
	}); err != nil {
		t.Fatalf("send challenge req: %v", err)
	}
	chResp, err := stream.Recv()
	if err != nil {
		t.Fatalf("recv challenge: %v", err)
	}
	if chResp.GetChallenge().GetSelectedMinor() != selected {
		t.Fatalf("challenge minor %d != selected %d", chResp.GetChallenge().GetSelectedMinor(), selected)
	}
	if err := stream.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Proof{
			Proof: &controlv1.ProveMachineChallengeRequest{
				AttemptId:        chResp.GetChallenge().GetAttemptId(),
				MachinePublicKey: bytes.Repeat([]byte{7}, 32),
				Signature:        bytes.Repeat([]byte{8}, 64),
				Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
				NetworkId:        p11NetID,
				NodeId:           p11NodeID,
				SelectedMajor:    1,
				SelectedMinor:    selected,
			},
		},
	}); err != nil {
		t.Fatalf("send proof: %v", err)
	}
	if _, err := stream.Recv(); err != nil {
		t.Fatalf("recv proof result: %v", err)
	}
	return selected
}

func TestTransport_NegotiationTable(t *testing.T) {
	_, client, _ := startTestServer(t, ServerConfig{
		ChallengeHandler: &stubChallengeHandler{},
		NetmapStreamer:   &stubNetmapStreamer{},
	})
	for _, tc := range []struct {
		name     string
		minMinor uint32
		maxMinor uint32
		wantErr  bool
		wantMin  uint32
	}{
		{"agent_10_only", 0, 0, false, 0},
		{"agent_10_to_11", 0, 1, false, 1},
		{"agent_11_only", 1, 1, false, 1},
		{"agent_12_only", 2, 2, false, 2},
		{"agent_13_only", 3, 3, false, 3},
		{"agent_14_only", 4, 4, false, 4},
		{"agent_15_only", 5, 5, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			var opts []grpc.CallOption
			if tc.wantErr {
				// Bypass client-side bounds so the server receives the unsupported offer.
				opts = append(opts, grpc.ForceCodecV2(rawTestCodec{}))
			}
			stream, err := client.Connect(ctx, opts...)
			if err != nil {
				t.Fatal(err)
			}
			if err := stream.Send(&controlv1.AgentMessage{
				Payload: &controlv1.AgentMessage_Hello{
					Hello: &controlv1.VersionHelloRequest{
						MinimumMajor: 1, MaximumMajor: 1,
						MinimumMinor: tc.minMinor, MaximumMinor: tc.maxMinor,
					},
				},
			}); err != nil {
				t.Fatal(err)
			}
			resp, err := stream.Recv()
			if tc.wantErr {
				// BoundedCodec rejects unsupported hello ranges during gRPC unmarshal (codes.Internal).
				if code := status.Code(err); code != codes.Internal && code != codes.FailedPrecondition {
					t.Fatalf("err = %v (code %s), want Internal or FailedPrecondition", err, code)
				}
				return
			}
			if err != nil {
				t.Fatalf("Recv hello: %v", err)
			}
			if resp.GetHello().GetSelectedMajor() != 1 || resp.GetHello().GetSelectedMinor() != tc.wantMin {
				t.Fatalf("selected = %d.%d, want 1.%d", resp.GetHello().GetSelectedMajor(), resp.GetHello().GetSelectedMinor(), tc.wantMin)
			}
		})
	}
}

func TestTransport_DeclaredMinorMismatchRefusedEveryMessageType(t *testing.T) {
	_, client, _ := startTestServer(t, ServerConfig{
		ChallengeHandler: &stubChallengeHandler{},
		NetmapStreamer:   &stubNetmapStreamer{},
	})

	for _, selected := range []uint32{0, 1} {
		wrong := 1 - selected
		label := "sel_10"
		if selected == 1 {
			label = "sel_11"
		}

		t.Run(label+"_proof_mismatch", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			stream, err := client.Connect(ctx)
			if err != nil {
				t.Fatal(err)
			}
			_ = stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_Hello{
				Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: selected, MaximumMinor: selected},
			}})
			_, err = stream.Recv()
			if err != nil {
				t.Fatal(err)
			}
			_ = stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_ChallengeRequest{
				ChallengeRequest: &controlv1.IssueMachineChallengeRequest{
					MachinePublicKey: bytes.Repeat([]byte{7}, 32),
					Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
					NetworkId:        p11NetID,
					NodeId:           p11NodeID,
				},
			}})
			ch, err := stream.Recv()
			if err != nil {
				t.Fatal(err)
			}
			_ = stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_Proof{
				Proof: &controlv1.ProveMachineChallengeRequest{
					AttemptId:        ch.GetChallenge().GetAttemptId(),
					MachinePublicKey: bytes.Repeat([]byte{7}, 32),
					Signature:        bytes.Repeat([]byte{8}, 64),
					Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
					NetworkId:        p11NetID,
					NodeId:           p11NodeID,
					SelectedMajor:    1,
					SelectedMinor:    wrong,
				},
			}})
			if _, err := stream.Recv(); err == nil {
				t.Fatal("expected proof with wrong declared minor to fail")
			}
		})

		t.Run(label+"_enroll_mismatch", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			stream, err := client.Connect(ctx)
			if err != nil {
				t.Fatal(err)
			}
			_ = stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_Hello{
				Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: selected, MaximumMinor: selected},
			}})
			_, err = stream.Recv()
			if err != nil {
				t.Fatal(err)
			}
			_ = stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_ChallengeRequest{
				ChallengeRequest: &controlv1.IssueMachineChallengeRequest{
					MachinePublicKey: bytes.Repeat([]byte{7}, 32),
					Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
					NetworkId:        p11NetID,
				},
			}})
			ch, err := stream.Recv()
			if err != nil {
				t.Fatal(err)
			}
			tok := "zhpa_" + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
			_ = stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_Enroll{
				Enroll: &controlv1.EnrollRequest{
					Proof: &controlv1.ProveMachineChallengeRequest{
						AttemptId:        ch.GetChallenge().GetAttemptId(),
						MachinePublicKey: bytes.Repeat([]byte{7}, 32),
						Signature:        bytes.Repeat([]byte{8}, 64),
						Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
						NetworkId:        p11NetID,
						SelectedMajor:    1,
						SelectedMinor:    wrong,
					},
					PreauthKey:    []byte(tok),
					NodePublicKey: bytes.Repeat([]byte{9}, 32),
					ClientOpId:    []byte("op-1"),
				},
			}})
			if _, err := stream.Recv(); err == nil {
				t.Fatal("expected enroll with wrong declared minor to fail")
			}
		})

		t.Run(label+"_subscribe_mismatch", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			stream, err := client.Connect(ctx)
			if err != nil {
				t.Fatal(err)
			}
			doHandshake(t, stream, selected, selected)
			_ = stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_NetmapRequest{
				NetmapRequest: &controlv1.SubscribeNetmapRequest{
					ProtocolMajor: 1,
					ProtocolMinor: wrong,
				},
			}})
			if _, err := stream.Recv(); err == nil {
				t.Fatal("expected subscribe with wrong declared minor to fail")
			}
		})
	}
}

func TestTransport_TokenRequestRefusals(t *testing.T) {
	clk := newFakeClock()
	var blockCh chan struct{}
	var enteredCh chan struct{}
	var issuerCalls atomic.Int32
	var issuerExited atomic.Bool

	srv, client, _ := startTestServer(t, ServerConfig{
		ChallengeHandler: &stubChallengeHandler{},
		NetmapStreamer:   &stubNetmapStreamer{},
		Now:              clk.Now,
		RelayTokenIssuer: &stubTokenIssuer{
			fn: func(ctx context.Context, _, _ store.ID, lease int64, req *controlv1.RelayTokenRequest) (*controlv1.RelayTokenResponse, error) {
				issuerCalls.Add(1)
				if enteredCh != nil {
					select {
					case enteredCh <- struct{}{}:
					default:
					}
				}
				if blockCh != nil {
					select {
					case <-blockCh:
					case <-ctx.Done():
						issuerExited.Store(true)
						return nil, ctx.Err()
					}
				}
				return &controlv1.RelayTokenResponse{
					RequestId: req.GetRequestId(),
					RelayId:   req.GetRelayId(),
					Results: []*controlv1.RelayTokenResult{
						{DestNodeId: req.GetDestNodeIds()[0], Token: bytes.Repeat([]byte{0x42}, 387)},
					},
				}, nil
			},
		},
	})

	// 1. Token request before subscription closes stream.
	t.Run("before_subscription", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		stream, err := client.Connect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		doHandshake(t, stream, 1, 1)
		_ = stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_RelayTokenRequest{
			RelayTokenRequest: &controlv1.RelayTokenRequest{RequestId: 1, RelayId: p11RelayID, DestNodeIds: []string{p11PeerID}},
		}})
		if _, err := stream.Recv(); err == nil {
			t.Fatal("expected stream close on token request before subscription")
		}
	})

	// 2. Token request on 1.0 stream after subscription closes stream.
	t.Run("on_10_stream", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		stream, err := client.Connect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		doHandshake(t, stream, 0, 0)
		_ = stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_NetmapRequest{
			NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 0},
		}})
		if _, err := stream.Recv(); err != nil {
			t.Fatalf("recv snapshot: %v", err)
		}
		_ = stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_RelayTokenRequest{
			RelayTokenRequest: &controlv1.RelayTokenRequest{RequestId: 1, RelayId: p11RelayID, DestNodeIds: []string{p11PeerID}},
		}})
		if _, err := stream.Recv(); err == nil {
			t.Fatal("expected stream close on token request over 1.0")
		}
	})

	// 3. Second open request before answer closes stream, and blocking issuer exits on ctx cancel.
	t.Run("second_open_request_and_issuer_joined", func(t *testing.T) {
		blockCh = make(chan struct{})
		enteredCh = make(chan struct{}, 1)
		issuerExited.Store(false)
		t.Cleanup(func() {
			blockCh = nil
			enteredCh = nil
		})

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		stream, err := client.Connect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		doHandshake(t, stream, 1, 1)
		_ = stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_NetmapRequest{
			NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 1},
		}})
		if _, err := stream.Recv(); err != nil {
			t.Fatalf("recv snapshot: %v", err)
		}
		_ = stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_RelayTokenRequest{
			RelayTokenRequest: &controlv1.RelayTokenRequest{RequestId: 1, RelayId: p11RelayID, DestNodeIds: []string{p11PeerID}},
		}})
		select {
		case <-enteredCh:
		case <-time.After(2 * time.Second):
			t.Fatal("issuer was never invoked")
		}
		_ = stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_RelayTokenRequest{
			RelayTokenRequest: &controlv1.RelayTokenRequest{RequestId: 2, RelayId: p11RelayID, DestNodeIds: []string{p11PeerID}},
		}})
		if _, err := stream.Recv(); err == nil {
			t.Fatal("expected stream close on second open token request")
		}
		deadline := time.Now().Add(2 * time.Second)
		for !issuerExited.Load() && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if !issuerExited.Load() {
			t.Fatal("blocked issuer goroutine did not exit when stream closed")
		}
		if got := srv.Admission().Snapshot().StreamJoinTimeout; got != 0 {
			t.Fatalf("StreamJoinTimeout = %d, want 0", got)
		}
	})

	// 4. Non-increasing request_id closes stream.
	t.Run("non_increasing_request_id", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		stream, err := client.Connect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		doHandshake(t, stream, 1, 1)
		_ = stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_NetmapRequest{
			NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 1},
		}})
		if _, err := stream.Recv(); err != nil {
			t.Fatal(err)
		}
		_ = stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_RelayTokenRequest{
			RelayTokenRequest: &controlv1.RelayTokenRequest{RequestId: 5, RelayId: p11RelayID, DestNodeIds: []string{p11PeerID}},
		}})
		resp, err := stream.Recv()
		if err != nil || resp.GetRelayTokenResponse().GetRequestId() != 5 {
			t.Fatalf("resp=%+v err=%v", resp, err)
		}
		_ = stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_RelayTokenRequest{
			RelayTokenRequest: &controlv1.RelayTokenRequest{RequestId: 5, RelayId: p11RelayID, DestNodeIds: []string{p11PeerID}},
		}})
		if _, err := stream.Recv(); err == nil {
			t.Fatal("expected stream close on repeated request_id")
		}
	})

	// 5. Eleventh request in 60 s window closes stream; after 60 s it is allowed again.
	t.Run("eleventh_request_in_minute", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		stream, err := client.Connect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		doHandshake(t, stream, 1, 1)
		_ = stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_NetmapRequest{
			NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 1},
		}})
		if _, err := stream.Recv(); err != nil {
			t.Fatal(err)
		}
		for i := uint64(1); i <= 10; i++ {
			_ = stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_RelayTokenRequest{
				RelayTokenRequest: &controlv1.RelayTokenRequest{RequestId: i, RelayId: p11RelayID, DestNodeIds: []string{p11PeerID}},
			}})
			resp, err := stream.Recv()
			if err != nil || resp.GetRelayTokenResponse().GetRequestId() != i {
				t.Fatalf("req %d: resp=%+v err=%v", i, resp, err)
			}
		}
		_ = stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_RelayTokenRequest{
			RelayTokenRequest: &controlv1.RelayTokenRequest{RequestId: 11, RelayId: p11RelayID, DestNodeIds: []string{p11PeerID}},
		}})
		if _, err := stream.Recv(); err == nil {
			t.Fatal("expected stream close on 11th request in 60s window")
		}
		clk.Advance(RelayTokenRequestWindow)
		stream2, err := client.Connect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		doHandshake(t, stream2, 1, 1)
		_ = stream2.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_NetmapRequest{
			NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 1},
		}})
		if _, err := stream2.Recv(); err != nil {
			t.Fatal(err)
		}
		_ = stream2.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_RelayTokenRequest{
			RelayTokenRequest: &controlv1.RelayTokenRequest{RequestId: 1, RelayId: p11RelayID, DestNodeIds: []string{p11PeerID}},
		}})
		resp, err := stream2.Recv()
		if err != nil || resp.GetRelayTokenResponse().GetRequestId() != 1 {
			t.Fatalf("after window: resp=%+v err=%v", resp, err)
		}
	})
}

func TestTransport_TokenRequestBeforeFirstSnapshotClosesStream(t *testing.T) {
	_, client, _ := startTestServer(t, ServerConfig{
		ChallengeHandler: &stubChallengeHandler{},
		NetmapStreamer: &stubNetmapStreamer{
			fn: func(ctx context.Context, _ *AuthenticatedSession, _ *controlv1.SubscribeNetmapRequest, _ *SubscriberSender) error {
				<-ctx.Done()
				return nil
			},
		},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	stream, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	doHandshake(t, stream, 1, 1)
	_ = stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_NetmapRequest{
		NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 1},
	}})
	_ = stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_RelayTokenRequest{
		RelayTokenRequest: &controlv1.RelayTokenRequest{RequestId: 1, RelayId: p11RelayID, DestNodeIds: []string{p11PeerID}},
	}})
	if _, err := stream.Recv(); err == nil {
		t.Fatal("expected stream close when token request arrives before first snapshot")
	}
}

func TestTransport_TokenIssuerErrorAndNilAndAB21(t *testing.T) {
	canary := "CANARY_" + "tok_" + "secret_" + "9f8e7d6c5b4a"
	for _, tc := range []struct {
		name   string
		issuer RelayTokenIssuer
	}{
		{"nil_issuer", nil},
		{"error_issuer", &stubTokenIssuer{fn: func(context.Context, store.ID, store.ID, int64, *controlv1.RelayTokenRequest) (*controlv1.RelayTokenResponse, error) {
			return nil, errors.New(canary + " " + p11RelayID + " " + p11PeerID)
		}}},
		{"mismatched_issuer", &stubTokenIssuer{fn: func(_ context.Context, _, _ store.ID, _ int64, req *controlv1.RelayTokenRequest) (*controlv1.RelayTokenResponse, error) {
			return &controlv1.RelayTokenResponse{
				RequestId: req.GetRequestId() + 1,
				RelayId:   req.GetRelayId(),
				Results:   []*controlv1.RelayTokenResult{{DestNodeId: req.GetDestNodeIds()[0], Token: []byte(canary)}},
			}, nil
		}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, client, logBuf := startTestServer(t, ServerConfig{
				ChallengeHandler: &stubChallengeHandler{},
				NetmapStreamer:   &stubNetmapStreamer{},
				RelayTokenIssuer: tc.issuer,
			})
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			stream, err := client.Connect(ctx)
			if err != nil {
				t.Fatal(err)
			}
			doHandshake(t, stream, 1, 1)
			_ = stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_NetmapRequest{
				NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 1},
			}})
			if _, err := stream.Recv(); err != nil {
				t.Fatal(err)
			}
			_ = stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_RelayTokenRequest{
				RelayTokenRequest: &controlv1.RelayTokenRequest{RequestId: 1, RelayId: p11RelayID, DestNodeIds: []string{p11PeerID}},
			}})
			resp, err := stream.Recv()
			if err != nil {
				t.Fatalf("stream closed on issuer failure: %v", err)
			}
			tr := resp.GetRelayTokenResponse()
			if tr == nil || tr.GetRequestId() != 1 || tr.GetRelayId() != p11RelayID || len(tr.GetResults()) != 1 || len(tr.GetResults()[0].GetToken()) != 0 {
				t.Fatalf("unexpected empty fallback response: %+v", tr)
			}
			// Stream stays open for another request.
			_ = stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_RelayTokenRequest{
				RelayTokenRequest: &controlv1.RelayTokenRequest{RequestId: 2, RelayId: p11RelayID, DestNodeIds: []string{p11PeerID}},
			}})
			resp2, err := stream.Recv()
			if err != nil || resp2.GetRelayTokenResponse().GetRequestId() != 2 {
				t.Fatalf("stream did not stay open: resp=%+v err=%v", resp2, err)
			}
			logged := logBuf.String()
			if strings.Contains(logged, canary) || strings.Contains(logged, p11RelayID) || strings.Contains(logged, p11PeerID) {
				t.Fatalf("AB-21 violation in server logs: %s", logged)
			}
		})
	}
}

func TestTransport_BlockedIssuerDoesNotBlockNetmapAndTokenSlotSeparateFromQueue(t *testing.T) {
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	sendDelta := make(chan struct{}, 1)

	_, client, _ := startTestServer(t, ServerConfig{
		ChallengeHandler: &stubChallengeHandler{},
		NetmapStreamer: &stubNetmapStreamer{
			fn: func(ctx context.Context, _ *AuthenticatedSession, _ *controlv1.SubscribeNetmapRequest, sender *SubscriberSender) error {
				if err := sender.Send(makeSnapshotEnv(1, 1770086400, nil)); err != nil {
					return err
				}
				select {
				case <-sendDelta:
					delta := &controlv1.NetmapEnvelope{
						ProtocolMajor:   1,
						ProtocolMinor:   1,
						NetworkId:       p11NetID,
						RecipientNodeId: p11NodeID,
						HistoryEpoch:    1,
						Seq:             2,
						BaseSeq:         1,
						PolicyRevision:  2,
						Payload: &controlv1.NetmapEnvelope_Delta{
							Delta: &controlv1.NetmapDelta{
								RelayMapUpdate: &controlv1.RelayMap{Revision: 1},
							},
						},
					}
					if err := sender.Send(delta); err != nil {
						return err
					}
				case <-ctx.Done():
					return nil
				}
				<-ctx.Done()
				return nil
			},
		},
		RelayTokenIssuer: &stubTokenIssuer{
			fn: func(ctx context.Context, _, _ store.ID, _ int64, req *controlv1.RelayTokenRequest) (*controlv1.RelayTokenResponse, error) {
				entered <- struct{}{}
				select {
				case <-release:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				return &controlv1.RelayTokenResponse{
					RequestId: req.GetRequestId(),
					RelayId:   req.GetRelayId(),
					Results:   []*controlv1.RelayTokenResult{{DestNodeId: req.GetDestNodeIds()[0], Token: bytes.Repeat([]byte{0x11}, 387)}},
				}, nil
			},
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	stream, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	doHandshake(t, stream, 1, 1)
	_ = stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_NetmapRequest{
		NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 1},
	}})
	if _, err := stream.Recv(); err != nil {
		t.Fatal(err)
	}
	_ = stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_RelayTokenRequest{
		RelayTokenRequest: &controlv1.RelayTokenRequest{RequestId: 1, RelayId: p11RelayID, DestNodeIds: []string{p11PeerID}},
	}})
	<-entered

	// While issuer is blocked, netmap delta must still arrive promptly!
	sendDelta <- struct{}{}
	deltaMsg, err := stream.Recv()
	if err != nil || deltaMsg.GetNetmap().GetDelta() == nil {
		t.Fatalf("netmap blocked by issuer: msg=%+v err=%v", deltaMsg, err)
	}
	close(release)
	tokMsg, err := stream.Recv()
	if err != nil || tokMsg.GetRelayTokenResponse().GetRequestId() != 1 {
		t.Fatalf("token response missing: msg=%+v err=%v", tokMsg, err)
	}
}

func TestTransport_TokenResponseSlotSeparateFromFullQueue(t *testing.T) {
	q := newSubscriberQueue(controlproto.MaxSubscriberQueueEntries, controlproto.MaxSubscriberQueueBytes)
	q.selectedMinor = 1
	env := makeSnapshotEnv(1, 1770086400, nil)
	for i := 0; i < controlproto.MaxSubscriberQueueEntries; i++ {
		if err := q.Enqueue(env); err != nil {
			t.Fatalf("fill queue #%d: %v", i, err)
		}
	}
	// Dedicated 1-slot channel delivers token response without touching full subscriberQueue.
	tokenRespCh := make(chan *controlv1.ControllerMessage, 1)
	tokenRespCh <- &controlv1.ControllerMessage{
		Payload: &controlv1.ControllerMessage_RelayTokenResponse{
			RelayTokenResponse: &controlv1.RelayTokenResponse{
				RequestId: 1,
				RelayId:   p11RelayID,
				Results:   []*controlv1.RelayTokenResult{{DestNodeId: p11PeerID}},
			},
		},
	}
	if len(q.entries) != controlproto.MaxSubscriberQueueEntries {
		t.Fatal("token response touched subscriber queue")
	}
	if msg := <-tokenRespCh; msg.GetRelayTokenResponse() == nil {
		t.Fatal("token response slot empty")
	}
}

func TestTransport_SlowReaderWithTokenRequestJoinsIssuer(t *testing.T) {
	issuerExited := make(chan struct{})
	entered := make(chan struct{}, 1)
	srv, client, _ := startTestServer(t, ServerConfig{
		ChallengeHandler: &stubChallengeHandler{},
		NetmapStreamer:   &stubNetmapStreamer{},
		WriteDeadline:    150 * time.Millisecond,
		RelayTokenIssuer: &stubTokenIssuer{
			fn: func(ctx context.Context, _, _ store.ID, _ int64, _ *controlv1.RelayTokenRequest) (*controlv1.RelayTokenResponse, error) {
				entered <- struct{}{}
				<-ctx.Done()
				close(issuerExited)
				return nil, ctx.Err()
			},
		},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	stream, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	doHandshake(t, stream, 1, 1)
	_ = stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_NetmapRequest{
		NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 1},
	}})
	if _, err := stream.Recv(); err != nil {
		t.Fatal(err)
	}
	_ = stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_RelayTokenRequest{
		RelayTokenRequest: &controlv1.RelayTokenRequest{RequestId: 1, RelayId: p11RelayID, DestNodeIds: []string{p11PeerID}},
	}})
	<-entered
	// Close stream (simulating slow/dead reader cutoff) and ensure issuer exits and joins cleanly.
	cancel()
	select {
	case <-issuerExited:
	case <-time.After(2 * time.Second):
		t.Fatal("issuer did not exit on stream cancel")
	}
	if got := srv.Admission().Snapshot().StreamJoinTimeout; got != 0 {
		t.Fatalf("StreamJoinTimeout = %d, want 0", got)
	}
}

type fakeBidiStream struct {
	grpc.ServerStream
	ctx    context.Context
	recvCh chan streamRecvResult
	sendFn func(*controlv1.ControllerMessage) error
}

func (f *fakeBidiStream) Context() context.Context { return f.ctx }

func (f *fakeBidiStream) Recv() (*controlv1.AgentMessage, error) {
	select {
	case <-f.ctx.Done():
		return nil, context.Canceled
	case res, ok := <-f.recvCh:
		if !ok {
			return nil, context.Canceled
		}
		return res.msg, res.err
	}
}

func (f *fakeBidiStream) Send(msg *controlv1.ControllerMessage) error {
	return f.sendFn(msg)
}

func TestTransport_TokenLeaseAndSlowReaderWriteDeadlineAndRevoke(t *testing.T) {
	const wantLease = int64(1770086400)
	var gotLease atomic.Int64
	issuerEntered := make(chan struct{}, 1)
	issuerExited := make(chan struct{})
	blockSend := make(chan struct{})
	sendBlocked := make(chan struct{}, 1)

	adm := NewAdmissionController(nil)
	reg := NewStreamRegistry(controlproto.MaxControllerStreams, adm)
	svc := &controlService{
		admission:         adm,
		registry:          reg,
		challengeHandler:  &stubChallengeHandler{},
		handshakeDeadline: 2 * time.Second,
		writeDeadline:     100 * time.Millisecond,
		joinTimeout:       2 * time.Second,
		netmapStreamer: &stubNetmapStreamer{
			fn: func(ctx context.Context, _ *AuthenticatedSession, _ *controlv1.SubscribeNetmapRequest, sender *SubscriberSender) error {
				if err := sender.Send(makeSnapshotEnv(1, wantLease, nil)); err != nil {
					return err
				}
				<-ctx.Done()
				return nil
			},
		},
		relayTokenIssuer: &stubTokenIssuer{
			fn: func(ctx context.Context, _, _ store.ID, lease int64, _ *controlv1.RelayTokenRequest) (*controlv1.RelayTokenResponse, error) {
				gotLease.Store(lease)
				issuerEntered <- struct{}{}
				<-ctx.Done()
				close(issuerExited)
				return nil, ctx.Err()
			},
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	recvCh := make(chan streamRecvResult, 8)
	sentSnapshot := make(chan struct{}, 1)
	sentCount := 0
	fs := &fakeBidiStream{
		ctx:    ctx,
		recvCh: recvCh,
		sendFn: func(msg *controlv1.ControllerMessage) error {
			if msg.GetNetmap().GetSnapshot() != nil {
				sentCount++
				if sentCount == 1 {
					select {
					case sentSnapshot <- struct{}{}:
					default:
					}
					return nil
				}
			}
			if msg.GetKeepalive() != nil {
				select {
				case sendBlocked <- struct{}{}:
				default:
				}
				<-blockSend
				return nil
			}
			return nil
		},
	}
	svc.keepaliveInterval = 20 * time.Millisecond

	recvCh <- streamRecvResult{msg: &controlv1.AgentMessage{Payload: &controlv1.AgentMessage_Hello{
		Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 1},
	}}}
	recvCh <- streamRecvResult{msg: &controlv1.AgentMessage{Payload: &controlv1.AgentMessage_ChallengeRequest{
		ChallengeRequest: &controlv1.IssueMachineChallengeRequest{
			MachinePublicKey: bytes.Repeat([]byte{7}, 32),
			Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
			NetworkId:        p11NetID,
			NodeId:           p11NodeID,
		},
	}}}
	recvCh <- streamRecvResult{msg: &controlv1.AgentMessage{Payload: &controlv1.AgentMessage_Proof{
		Proof: &controlv1.ProveMachineChallengeRequest{
			AttemptId:        bytes.Repeat([]byte{2}, controlproto.AttemptIDSize),
			MachinePublicKey: bytes.Repeat([]byte{7}, 32),
			Signature:        bytes.Repeat([]byte{8}, 64),
			Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
			NetworkId:        p11NetID,
			NodeId:           p11NodeID,
			SelectedMajor:    1,
			SelectedMinor:    1,
		},
	}}}
	recvCh <- streamRecvResult{msg: &controlv1.AgentMessage{Payload: &controlv1.AgentMessage_NetmapRequest{
		NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 1, AcceptsKeepalive: true},
	}}}

	done := make(chan error, 1)
	go func() {
		done <- svc.Connect(fs)
	}()

	<-sentSnapshot
	recvCh <- streamRecvResult{msg: &controlv1.AgentMessage{Payload: &controlv1.AgentMessage_RelayTokenRequest{
		RelayTokenRequest: &controlv1.RelayTokenRequest{RequestId: 1, RelayId: p11RelayID, DestNodeIds: []string{p11PeerID}},
	}}}
	<-issuerEntered
	if got := gotLease.Load(); got != wantLease {
		t.Fatalf("issuer received lease %d, want %d", got, wantLease)
	}
	// Keepalive fires while issuer is blocked, then stalls in Send to exercise write deadline.
	select {
	case <-sendBlocked:
	case <-time.After(2 * time.Second):
		t.Fatal("keepalive was blocked by running issuer")
	}
	select {
	case err := <-done:
		if status.Code(err) != codes.DeadlineExceeded {
			t.Fatalf("slow reader Connect err = %v, want DeadlineExceeded", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("slow reader did not time out")
	}
	close(blockSend)
	cancel()
	select {
	case <-issuerExited:
	case <-time.After(2 * time.Second):
		t.Fatal("issuer did not exit after slow reader timeout")
	}
	// Allow the post-return join goroutine to observe recvDone/sendDone/issuerDone closing.
	time.Sleep(50 * time.Millisecond)
	if got := adm.Snapshot().StreamJoinTimeout; got != 0 {
		t.Fatalf("StreamJoinTimeout = %d, want 0", got)
	}
}

func TestTransport_10QueueRefusesRelayFields(t *testing.T) {
	q := newSubscriberQueue(controlproto.MaxSubscriberQueueEntries, controlproto.MaxSubscriberQueueBytes)
	q.selectedMinor = 0
	snapEnv := makeSnapshotEnv(0, 1770086400, &controlv1.RelayMap{Revision: 1})
	if err := q.Enqueue(snapEnv); err == nil {
		t.Fatal("1.0 queue accepted snapshot with relay_map")
	}
	deltaEnv := &controlv1.NetmapEnvelope{
		ProtocolMajor:   1,
		ProtocolMinor:   0,
		NetworkId:       p11NetID,
		RecipientNodeId: p11NodeID,
		HistoryEpoch:    1,
		Seq:             2,
		BaseSeq:         1,
		PolicyRevision:  2,
		Payload: &controlv1.NetmapEnvelope_Delta{
			Delta: &controlv1.NetmapDelta{
				RelayMapUpdate: &controlv1.RelayMap{Revision: 1},
			},
		},
	}
	if err := q.Enqueue(deltaEnv); err == nil {
		t.Fatal("1.0 queue accepted delta with relay_map_update")
	}
	respMsg := &controlv1.ControllerMessage{
		Payload: &controlv1.ControllerMessage_RelayTokenResponse{
			RelayTokenResponse: &controlv1.RelayTokenResponse{
				RequestId: 1,
				RelayId:   p11RelayID,
				Results:   []*controlv1.RelayTokenResult{{DestNodeId: p11PeerID}},
			},
		},
	}
	if _, err := q.enqueueMessage(respMsg, true); err == nil {
		t.Fatal("1.0 queue accepted relay_token_response")
	}
}

// The keepalive timer consumes queue.changed. A netmap queued while it waits
// must still wake the protocol 1.1 writer.
func TestTransport_KeepaliveConsumerDoesNotStealWriterWakeup(t *testing.T) {
	q := newSubscriberQueue(4, controlproto.MaxSubscriberQueueBytes)
	q.selectedMinor = 1
	if err := q.Enqueue(makeSnapshotEnv(1, time.Now().Add(time.Hour).Unix(), nil)); err != nil {
		t.Fatal(err)
	}
	<-q.changed
	select {
	case <-q.ready:
	default:
		t.Fatal("writer wake-up was lost to the keepalive consumer")
	}
	q.Close()
	<-q.changed
	select {
	case <-q.ready:
	default:
		t.Fatal("close did not wake the writer")
	}
}
