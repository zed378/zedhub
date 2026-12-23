package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/diag"
	"github.com/zed378/zedhub/internal/relaytoken"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

const (
	testV11CtrlID  = "controller.test"
	testV11NetID   = "11111111-1111-4111-8111-111111111111"
	testV11NodeID  = "22222222-2222-4222-8222-222222222222"
	testV11PeerA   = "33333333-3333-4333-8333-333333333333"
	testV11PeerB   = "44444444-4444-4444-8444-444444444444"
	testV11RelayID = "55555555-5555-4555-8555-555555555555"
)

func testSignRelayToken(t *testing.T, seedByte byte, relayID, srcID, dstID string, tokenIDByte byte) (relaytoken.Token, []byte) {
	t.Helper()
	seed := bytes.Repeat([]byte{seedByte}, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	var tokID [relaytoken.TokenIDSize]byte
	for i := range tokID {
		tokID[i] = tokenIDByte + byte(i)
	}
	now := time.Now().UTC().Unix()
	claims := relaytoken.Claims{
		Version:             relaytoken.Version,
		TokenID:             tokID,
		ControllerID:        testV11CtrlID,
		RelayID:             relayID,
		NetworkID:           testV11NetID,
		SourceNodeID:        srcID,
		SourceMachinePubKey: [32]byte{3},
		SourceNodePubKey:    [32]byte{1},
		DestNodeID:          dstID,
		DestNodePubKey:      [32]byte{2},
		TransportScope:      relaytoken.TransportScopeTCPTLS,
		IssuedAt:            now,
		NotBefore:           now,
		ExpiresAt:           now + 300,
		SessionMax:          now + 3600,
	}
	tok, err := claims.Sign(priv)
	if err != nil {
		t.Fatalf("sign synthetic relay token: %v", err)
	}
	raw, ok := tok.Bytes()
	if !ok {
		t.Fatal("signed token returned empty bytes")
	}
	return tok, raw
}

func testSnapshotEnvelope(minor uint32, seq uint64, rm *controlv1.RelayMap, pub [32]byte) *controlv1.NetmapEnvelope {
	now := time.Now().UTC().Unix()
	return &controlv1.NetmapEnvelope{
		ProtocolMajor:     1,
		ProtocolMinor:     minor,
		NetworkId:         testV11NetID,
		RecipientNodeId:   testV11NodeID,
		HistoryEpoch:      1,
		Seq:               seq,
		PolicyRevision:    seq,
		LeaseIssuedUnixS:  now,
		LeaseExpiresUnixS: now + 3600,
		Payload: &controlv1.NetmapEnvelope_Snapshot{
			Snapshot: &controlv1.NetmapSnapshot{
				Self: &controlv1.SelfNode{
					NodeId:              testV11NodeID,
					NetworkId:           testV11NetID,
					LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
					NodePublicKey:       append([]byte(nil), pub[:]...),
					Addresses:           []string{"100.64.0.1/32", "fd00::1/128"},
					NodeKeyExpiresUnixS: now + 7200,
				},
				RelayMap: rm,
			},
		},
	}
}

func testRelayMap(rev uint64) *controlv1.RelayMap {
	return &controlv1.RelayMap{
		Revision: rev,
		Relays: []*controlv1.RelayEntry{{
			RelayId:       testV11RelayID,
			Hostname:      "relay-1.zhlab.test",
			TlsServerName: "relay-1.zhlab.test",
			TcpPort:       443,
			UdpStunPort:   3478,
			Addresses:     []string{"192.0.2.10"},
		}},
	}
}

type captureNetmapHandler struct {
	mu          sync.Mutex
	selectedVer controlproto.ProtocolVersion
	envelopes   []*controlv1.NetmapEnvelope
	onEnv       func(int, *controlv1.NetmapEnvelope)
}

func (h *captureNetmapHandler) BuildSubscribeRequest(_ context.Context, v controlproto.ProtocolVersion) (*controlv1.SubscribeNetmapRequest, error) {
	h.mu.Lock()
	h.selectedVer = v
	h.mu.Unlock()
	return &controlv1.SubscribeNetmapRequest{
		ProtocolMajor: v.Major,
		ProtocolMinor: v.Minor,
	}, nil
}

func (h *captureNetmapHandler) HandleNetmap(_ context.Context, env *controlv1.NetmapEnvelope) error {
	h.mu.Lock()
	h.envelopes = append(h.envelopes, env)
	n := len(h.envelopes)
	cb := h.onEnv
	h.mu.Unlock()
	if cb != nil {
		cb(n, env)
	}
	return nil
}

func TestClient_DefaultOfferHelloRange10To11(t *testing.T) {
	cli, err := NewClient(ClientConfig{
		ControllerURL: "https://controller.test:443",
		Authenticator: noopAuthenticator{},
		NetmapHandler: noopNetmapHandler{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if cli.cfg.OfferHello.GetMinimumMajor() != 1 || cli.cfg.OfferHello.GetMaximumMajor() != 1 ||
		cli.cfg.OfferHello.GetMinimumMinor() != 0 || cli.cfg.OfferHello.GetMaximumMinor() != 1 {
		t.Fatalf("unexpected default OfferHello range: %+v", cli.cfg.OfferHello)
	}
}

func TestClient_Negotiates10And11AndEnroll11(t *testing.T) {
	for _, serverMax := range []uint32{0, 1} {
		t.Run(fmt.Sprintf("auth_server_1.%d", serverMax), func(t *testing.T) {
			id, err := keys.Generate()
			if err != nil {
				t.Fatal(err)
			}
			pub := id.PublicKeys()
			cert, pool := testSelfSignedServerCert(t, "127.0.0.1")
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			var mu sync.Mutex
			var gotHello controlv1.VersionHelloRequest
			var gotSub *controlv1.SubscribeNetmapRequest

			gs := grpc.NewServer(
				grpc.Creds(credentials.NewTLS(&tls.Config{
					MinVersion:   tls.VersionTLS13,
					MaxVersion:   tls.VersionTLS13,
					Certificates: []tls.Certificate{cert},
					NextProtos:   []string{"h2"},
				})),
				grpc.ForceServerCodecV2(controlproto.BoundedCodec{}),
			)
			controlv1.RegisterControlServiceServer(gs, &compatMockServer{
				handler: func(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
					msg, err := stream.Recv()
					if err != nil {
						return err
					}
					mu.Lock()
					gotHello = *msg.GetHello()
					mu.Unlock()
					sel, err := controlproto.NegotiateVersionForVersion(msg.GetHello(), serverMax)
					if err != nil {
						return err
					}
					if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Hello{Hello: &controlv1.VersionHelloResponse{SelectedMajor: sel.Major, SelectedMinor: sel.Minor}}}); err != nil {
						return err
					}
					if _, err := stream.Recv(); err != nil {
						return err
					}
					nonce := bytes.Repeat([]byte{0x11}, controlproto.NonceSize)
					attempt := bytes.Repeat([]byte{0x22}, controlproto.AttemptIDSize)
					epoch := bytes.Repeat([]byte{0x33}, controlproto.BootEpochSize)
					if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Challenge{Challenge: &controlv1.MachineChallenge{
						Nonce: nonce, AttemptId: attempt, ControllerBootEpoch: epoch,
						ControllerId: testV11CtrlID, SelectedMajor: sel.Major, SelectedMinor: sel.Minor,
					}}}); err != nil {
						return err
					}
					proofMsg, err := stream.Recv()
					if err != nil {
						return err
					}
					proof := proofMsg.GetProof()
					if proof.GetSelectedMinor() != sel.Minor {
						return status.Error(codes.Unauthenticated, "wrong proof minor")
					}
					var nArr [controlproto.NonceSize]byte
					var aArr [controlproto.AttemptIDSize]byte
					var eArr [controlproto.BootEpochSize]byte
					copy(nArr[:], nonce)
					copy(aArr[:], attempt)
					copy(eArr[:], epoch)
					tr, err := controlproto.BuildChallengeTranscriptForVersion(controlproto.ChallengeTranscriptParams{
						Nonce: nArr, AttemptID: aArr, MachinePubKey: pub.Machine, BootEpoch: eArr,
						ControllerID: testV11CtrlID, NetworkID: testV11NetID, NodeID: testV11NodeID,
						Operation:     controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
						SelectedMajor: sel.Major, SelectedMinor: sel.Minor,
					}, sel.Minor)
					if err != nil {
						return err
					}
					if !ed25519.Verify(pub.Machine[:], tr, proof.GetSignature()) {
						return status.Error(codes.Unauthenticated, "bad sig")
					}
					if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_ProofResult{ProofResult: &controlv1.MachineChallengeProofResponse{}}}); err != nil {
						return err
					}
					subMsg, err := stream.Recv()
					if err != nil {
						return err
					}
					mu.Lock()
					gotSub = subMsg.GetNetmapRequest()
					mu.Unlock()
					var rm *controlv1.RelayMap
					if sel.Minor == 1 {
						rm = testRelayMap(1)
					}
					if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Netmap{Netmap: testSnapshotEnvelope(sel.Minor, 1, rm, pub.Node)}}); err != nil {
						return err
					}
					return nil
				},
			})
			var wg sync.WaitGroup
			wg.Add(1)
			go func() { defer wg.Done(); _ = gs.Serve(ln) }()
			t.Cleanup(func() { gs.Stop(); _ = ln.Close(); wg.Wait() })

			auth, err := NewMachineAuthenticator(MachineAuthenticatorConfig{
				Identity: id, ControllerID: testV11CtrlID, NetworkID: testV11NetID, NodeID: testV11NodeID,
			})
			if err != nil {
				t.Fatal(err)
			}
			nm := &captureNetmapHandler{}
			cli, err := NewClient(ClientConfig{
				ControllerURL: "https://" + ln.Addr().String(),
				RootCAs:       pool,
				Authenticator: auth,
				NetmapHandler: nm,
			})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			runErr := cli.DialAndRunOnce(ctx)
			if !errors.Is(runErr, errControlStreamClosed) {
				t.Fatalf("DialAndRunOnce = %v, want errControlStreamClosed", runErr)
			}
			mu.Lock()
			defer mu.Unlock()
			if gotHello.GetMinimumMinor() != 0 || gotHello.GetMaximumMinor() != 1 {
				t.Fatalf("offered minor range = %d..%d, want 0..1", gotHello.GetMinimumMinor(), gotHello.GetMaximumMinor())
			}
			if gotSub.GetProtocolMinor() != serverMax {
				t.Fatalf("subscribe minor = %d, want %d", gotSub.GetProtocolMinor(), serverMax)
			}
			if nm.selectedVer.Minor != serverMax || len(nm.envelopes) != 1 {
				t.Fatalf("netmap handler ver=%+v count=%d", nm.selectedVer, len(nm.envelopes))
			}
			if serverMax == 1 && nm.envelopes[0].GetSnapshot().GetRelayMap() == nil {
				t.Fatal("1.1 snapshot lost relay_map")
			}
		})
	}

	t.Run("enroll_1.1", func(t *testing.T) {
		cfg := enrollmentTestConfig(t)
		cfg.ControllerID = testV11CtrlID
		cfg.NetworkID = testV11NetID
		pub := cfg.Identity.PublicKeys()
		var mu sync.Mutex
		var gotHello controlv1.VersionHelloRequest
		serveEnrollmentTest(t, &cfg, func(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
			msg, err := stream.Recv()
			if err != nil {
				return err
			}
			mu.Lock()
			gotHello = *msg.GetHello()
			mu.Unlock()
			if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Hello{Hello: &controlv1.VersionHelloResponse{SelectedMajor: 1, SelectedMinor: 1}}}); err != nil {
				return err
			}
			if _, err := stream.Recv(); err != nil {
				return err
			}
			nonce := bytes.Repeat([]byte{0x11}, controlproto.NonceSize)
			attempt := bytes.Repeat([]byte{0x22}, controlproto.AttemptIDSize)
			epoch := bytes.Repeat([]byte{0x33}, controlproto.BootEpochSize)
			if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Challenge{Challenge: &controlv1.MachineChallenge{
				Nonce: nonce, AttemptId: attempt, ControllerBootEpoch: epoch,
				ControllerId: testV11CtrlID, SelectedMajor: 1, SelectedMinor: 1,
			}}}); err != nil {
				return err
			}
			enrMsg, err := stream.Recv()
			if err != nil {
				return err
			}
			proof := enrMsg.GetEnroll().GetProof()
			if proof.GetSelectedMinor() != 1 {
				return status.Error(codes.Unauthenticated, "wrong enroll proof minor")
			}
			var nArr [controlproto.NonceSize]byte
			var aArr [controlproto.AttemptIDSize]byte
			var eArr [controlproto.BootEpochSize]byte
			copy(nArr[:], nonce)
			copy(aArr[:], attempt)
			copy(eArr[:], epoch)
			tr, err := controlproto.BuildChallengeTranscriptForVersion(controlproto.ChallengeTranscriptParams{
				Nonce: nArr, AttemptID: aArr, MachinePubKey: pub.Machine, BootEpoch: eArr,
				ControllerID: testV11CtrlID, NetworkID: testV11NetID, NodeID: "",
				Operation:     controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
				SelectedMajor: 1, SelectedMinor: 1,
			}, 1)
			if err != nil {
				return err
			}
			if !ed25519.Verify(pub.Machine[:], tr, proof.GetSignature()) {
				return status.Error(codes.Unauthenticated, "bad enroll sig")
			}
			if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_EnrollResult{EnrollResult: &controlv1.EnrollResponse{
				Self: &controlv1.SelfNode{
					NodeId: testV11NodeID, NetworkId: testV11NetID,
					LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
					NodePublicKey:       append([]byte(nil), pub.Node[:]...),
					Addresses:           []string{"100.64.0.1/32", "fd00::1/128"},
					NodeKeyExpiresUnixS: time.Now().UTC().Add(time.Hour).Unix(),
				},
			}}}); err != nil {
				return err
			}
			_, err = stream.Recv()
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		self, err := Enroll(ctx, cfg)
		if err != nil {
			t.Fatalf("Enroll 1.1 failed: %v", err)
		}
		if self.GetNodeId() != testV11NodeID {
			t.Fatalf("unexpected enrolled node: %s", self.GetNodeId())
		}
		mu.Lock()
		defer mu.Unlock()
		if gotHello.GetMinimumMinor() != 0 || gotHello.GetMaximumMinor() != 1 {
			t.Fatalf("enroll offered minor range = %d..%d, want 0..1", gotHello.GetMinimumMinor(), gotHello.GetMaximumMinor())
		}
	})
}

func TestClient_RejectsOutOfRangeSelectedMinor(t *testing.T) {
	cert, pool := testSelfSignedServerCert(t, "127.0.0.1")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gs := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(&tls.Config{
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h2"},
		})),
		grpc.ForceServerCodecV2(controlproto.BoundedCodec{}),
	)
	controlv1.RegisterControlServiceServer(gs, &compatMockServer{
		handler: func(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
			if _, err := stream.Recv(); err != nil {
				return err
			}
			return stream.Send(&controlv1.ControllerMessage{
				Payload: &controlv1.ControllerMessage_Hello{
					Hello: &controlv1.VersionHelloResponse{SelectedMajor: 1, SelectedMinor: 2},
				},
			})
		},
	})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); _ = gs.Serve(ln) }()
	t.Cleanup(func() { gs.Stop(); _ = ln.Close(); wg.Wait() })

	cli, err := NewClient(ClientConfig{
		ControllerURL: "https://" + ln.Addr().String(),
		RootCAs:       pool,
		Authenticator: noopAuthenticator{},
		NetmapHandler: noopNetmapHandler{},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	runErr := cli.DialAndRunOnce(ctx)
	if runErr == nil {
		t.Fatal("selected minor 2 accepted")
	}
}

func TestClient_Rejects11MessageOn10Stream(t *testing.T) {
	for _, kind := range []string{"relay_token_response", "netmap_with_relay_map"} {
		t.Run(kind, func(t *testing.T) {
			id, err := keys.Generate()
			if err != nil {
				t.Fatal(err)
			}
			pub := id.PublicKeys()
			cert, pool := testSelfSignedServerCert(t, "127.0.0.1")
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			gs := grpc.NewServer(
				grpc.Creds(credentials.NewTLS(&tls.Config{
					MinVersion:   tls.VersionTLS13,
					MaxVersion:   tls.VersionTLS13,
					Certificates: []tls.Certificate{cert},
					NextProtos:   []string{"h2"},
				})),
				grpc.ForceServerCodecV2(controlproto.BoundedCodec{}),
			)
			controlv1.RegisterControlServiceServer(gs, &compatMockServer{
				handler: func(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
					if _, err := stream.Recv(); err != nil {
						return err
					}
					if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Hello{Hello: &controlv1.VersionHelloResponse{SelectedMajor: 1, SelectedMinor: 0}}}); err != nil {
						return err
					}
					if _, err := stream.Recv(); err != nil {
						return err
					}
					if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Challenge{Challenge: &controlv1.MachineChallenge{
						Nonce: bytes.Repeat([]byte{2}, controlproto.NonceSize), AttemptId: bytes.Repeat([]byte{1}, controlproto.AttemptIDSize),
						ControllerBootEpoch: bytes.Repeat([]byte{3}, controlproto.BootEpochSize), ControllerId: testV11CtrlID,
						SelectedMajor: 1, SelectedMinor: 0,
					}}}); err != nil {
						return err
					}
					if _, err := stream.Recv(); err != nil {
						return err
					}
					if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_ProofResult{ProofResult: &controlv1.MachineChallengeProofResponse{}}}); err != nil {
						return err
					}
					if _, err := stream.Recv(); err != nil {
						return err
					}
					if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Netmap{Netmap: testSnapshotEnvelope(0, 1, nil, pub.Node)}}); err != nil {
						return err
					}
					if kind == "relay_token_response" {
						return stream.Send(&controlv1.ControllerMessage{
							Payload: &controlv1.ControllerMessage_RelayTokenResponse{
								RelayTokenResponse: &controlv1.RelayTokenResponse{
									RequestId: 1,
									RelayId:   testV11RelayID,
									Results:   []*controlv1.RelayTokenResult{{DestNodeId: testV11PeerA}},
								},
							},
						})
					}
					return stream.Send(&controlv1.ControllerMessage{
						Payload: &controlv1.ControllerMessage_Netmap{
							Netmap: testSnapshotEnvelope(0, 2, testRelayMap(1), pub.Node),
						},
					})
				},
			})
			var wg sync.WaitGroup
			wg.Add(1)
			go func() { defer wg.Done(); _ = gs.Serve(ln) }()
			t.Cleanup(func() { gs.Stop(); _ = ln.Close(); wg.Wait() })

			cli, err := NewClient(ClientConfig{
				ControllerURL: "https://" + ln.Addr().String(),
				RootCAs:       pool,
				Authenticator: stubAuthOK{},
				NetmapHandler: &captureNetmapHandler{},
			})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			runErr := cli.DialAndRunOnce(ctx)
			if runErr == nil || errors.Is(runErr, errControlStreamClosed) {
				t.Fatalf("1.1 %s on 1.0 stream was not rejected: %v", kind, runErr)
			}
		})
	}
}

func TestClient_RequestRelayTokens_InvalidArgsAndUnavailable(t *testing.T) {
	cli, err := NewClient(ClientConfig{
		ControllerURL: "https://controller.test:443",
		Authenticator: noopAuthenticator{},
		NetmapHandler: noopNetmapHandler{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cli.RequestRelayTokens(context.Background(), testV11RelayID, []string{testV11PeerA}); !errors.Is(err, ErrRelayTokensUnavailable) {
		t.Fatalf("unsubscribed call = %v, want ErrRelayTokensUnavailable", err)
	}
	var nilCtx context.Context
	if _, err := cli.RequestRelayTokens(nilCtx, testV11RelayID, []string{testV11PeerA}); !errors.Is(err, ErrInvalidRelayTokenRequest) {
		t.Fatalf("nil ctx = %v, want ErrInvalidRelayTokenRequest", err)
	}
	if _, err := cli.RequestRelayTokens(context.Background(), "not-a-uuid", []string{testV11PeerA}); !errors.Is(err, ErrInvalidRelayTokenRequest) {
		t.Fatalf("bad relay_id = %v, want ErrInvalidRelayTokenRequest", err)
	}
	if _, err := cli.RequestRelayTokens(context.Background(), testV11RelayID, nil); !errors.Is(err, ErrInvalidRelayTokenRequest) {
		t.Fatalf("empty peers = %v, want ErrInvalidRelayTokenRequest", err)
	}
	if _, err := cli.RequestRelayTokens(context.Background(), testV11RelayID, []string{testV11PeerA, testV11PeerA}); !errors.Is(err, ErrInvalidRelayTokenRequest) {
		t.Fatalf("duplicate peers = %v, want ErrInvalidRelayTokenRequest", err)
	}
}

func TestClient_RequestRelayTokens_RefusedOn10Stream(t *testing.T) {
	cert, pool := testSelfSignedServerCert(t, "127.0.0.1")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pub := [32]byte{1}
	gs := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(&tls.Config{
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h2"},
		})),
		grpc.ForceServerCodecV2(controlproto.BoundedCodec{}),
	)
	controlv1.RegisterControlServiceServer(gs, &compatMockServer{
		handler: func(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
			if _, err := stream.Recv(); err != nil {
				return err
			}
			if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Hello{Hello: &controlv1.VersionHelloResponse{SelectedMajor: 1, SelectedMinor: 0}}}); err != nil {
				return err
			}
			if _, err := stream.Recv(); err != nil {
				return err
			}
			if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Challenge{Challenge: &controlv1.MachineChallenge{
				Nonce: bytes.Repeat([]byte{2}, controlproto.NonceSize), AttemptId: bytes.Repeat([]byte{1}, controlproto.AttemptIDSize),
				ControllerBootEpoch: bytes.Repeat([]byte{3}, controlproto.BootEpochSize), ControllerId: testV11CtrlID,
				SelectedMajor: 1, SelectedMinor: 0,
			}}}); err != nil {
				return err
			}
			if _, err := stream.Recv(); err != nil {
				return err
			}
			if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_ProofResult{ProofResult: &controlv1.MachineChallengeProofResponse{}}}); err != nil {
				return err
			}
			if _, err := stream.Recv(); err != nil {
				return err
			}
			if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Netmap{Netmap: testSnapshotEnvelope(0, 1, nil, pub)}}); err != nil {
				return err
			}
			<-stream.Context().Done()
			return stream.Context().Err()
		},
	})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); _ = gs.Serve(ln) }()
	t.Cleanup(func() { gs.Stop(); _ = ln.Close(); wg.Wait() })

	ready := make(chan struct{}, 1)
	nm := &captureNetmapHandler{onEnv: func(n int, _ *controlv1.NetmapEnvelope) {
		if n == 1 {
			ready <- struct{}{}
		}
	}}
	cli, err := NewClient(ClientConfig{
		ControllerURL: "https://" + ln.Addr().String(),
		RootCAs:       pool,
		Authenticator: stubAuthOK{},
		NetmapHandler: nm,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- cli.DialAndRunOnce(ctx) }()

	<-ready
	if _, err := cli.RequestRelayTokens(ctx, testV11RelayID, []string{testV11PeerA}); !errors.Is(err, ErrRelayTokensUnavailable) {
		t.Fatalf("RequestRelayTokens on 1.0 stream = %v, want ErrRelayTokensUnavailable", err)
	}
	cancel()
	if err := <-done; err == nil {
		t.Fatal("canceled stream ended without an error")
	}
}

func TestClient_RequestRelayTokens_ExchangeOrderRedactionAndNetmapNotDelayed(t *testing.T) {
	tokA, rawA := testSignRelayToken(t, 0x41, testV11RelayID, testV11NodeID, testV11PeerA, 0x10)
	defer tokA.Zero()

	cert, pool := testSelfSignedServerCert(t, "127.0.0.1")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pub := [32]byte{1}
	deltaSeen := make(chan struct{}, 1)
	releaseReq1 := make(chan struct{})
	reqCount := 0
	var reqIDs []uint64
	var reqMu sync.Mutex

	gs := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(&tls.Config{
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h2"},
		})),
		grpc.ForceServerCodecV2(controlproto.BoundedCodec{}),
	)
	controlv1.RegisterControlServiceServer(gs, &compatMockServer{
		handler: func(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
			if _, err := stream.Recv(); err != nil {
				return err
			}
			if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Hello{Hello: &controlv1.VersionHelloResponse{SelectedMajor: 1, SelectedMinor: 1}}}); err != nil {
				return err
			}
			if _, err := stream.Recv(); err != nil {
				return err
			}
			if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Challenge{Challenge: &controlv1.MachineChallenge{
				Nonce: bytes.Repeat([]byte{2}, controlproto.NonceSize), AttemptId: bytes.Repeat([]byte{1}, controlproto.AttemptIDSize),
				ControllerBootEpoch: bytes.Repeat([]byte{3}, controlproto.BootEpochSize), ControllerId: testV11CtrlID,
				SelectedMajor: 1, SelectedMinor: 1,
			}}}); err != nil {
				return err
			}
			if _, err := stream.Recv(); err != nil {
				return err
			}
			if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_ProofResult{ProofResult: &controlv1.MachineChallengeProofResponse{}}}); err != nil {
				return err
			}
			if _, err := stream.Recv(); err != nil {
				return err
			}
			if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Netmap{Netmap: testSnapshotEnvelope(1, 1, testRelayMap(1), pub)}}); err != nil {
				return err
			}
			for {
				msg, err := stream.Recv()
				if err != nil {
					return err
				}
				tr := msg.GetRelayTokenRequest()
				if tr == nil {
					return status.Error(codes.InvalidArgument, "expected token request")
				}
				reqMu.Lock()
				reqCount++
				n := reqCount
				reqIDs = append(reqIDs, tr.GetRequestId())
				reqMu.Unlock()
				if n == 1 {
					if err := stream.Send(&controlv1.ControllerMessage{
						Payload: &controlv1.ControllerMessage_Netmap{
							Netmap: &controlv1.NetmapEnvelope{
								ProtocolMajor: 1, ProtocolMinor: 1,
								NetworkId: testV11NetID, RecipientNodeId: testV11NodeID,
								HistoryEpoch: 1, Seq: 2, BaseSeq: 1, PolicyRevision: 2,
								Payload: &controlv1.NetmapEnvelope_Delta{Delta: &controlv1.NetmapDelta{}},
							},
						},
					}); err != nil {
						return err
					}
					select {
					case <-releaseReq1:
					case <-stream.Context().Done():
						return stream.Context().Err()
					}
				}
				results := make([]*controlv1.RelayTokenResult, len(tr.GetDestNodeIds()))
				for i, peerID := range tr.GetDestNodeIds() {
					var tokBytes []byte
					if peerID == testV11PeerA {
						tokBytes = append([]byte(nil), rawA...)
					}
					results[i] = &controlv1.RelayTokenResult{DestNodeId: peerID, Token: tokBytes}
				}
				if err := stream.Send(&controlv1.ControllerMessage{
					Payload: &controlv1.ControllerMessage_RelayTokenResponse{
						RelayTokenResponse: &controlv1.RelayTokenResponse{
							RequestId: tr.GetRequestId(),
							RelayId:   tr.GetRelayId(),
							Results:   results,
						},
					},
				}); err != nil {
					return err
				}
			}
		},
	})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); _ = gs.Serve(ln) }()
	t.Cleanup(func() { gs.Stop(); _ = ln.Close(); wg.Wait() })

	ready := make(chan struct{}, 1)
	nm := &captureNetmapHandler{
		onEnv: func(n int, _ *controlv1.NetmapEnvelope) {
			if n == 1 {
				ready <- struct{}{}
			}
			if n == 2 {
				deltaSeen <- struct{}{}
			}
		},
	}
	cli, err := NewClient(ClientConfig{
		ControllerURL: "https://" + ln.Addr().String(),
		RootCAs:       pool,
		Authenticator: stubAuthOK{},
		NetmapHandler: nm,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- cli.DialAndRunOnce(ctx) }()

	<-ready
	deadline := time.Now().Add(time.Second)
	for {
		cli.mu.Lock()
		active := cli.tokenSession != nil
		cli.mu.Unlock()
		if active || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}

	type reqRes struct {
		tokens []relaytoken.Token
		err    error
	}
	res1Ch := make(chan reqRes, 1)
	go func() {
		toks, err := cli.RequestRelayTokens(ctx, testV11RelayID, []string{testV11PeerB, testV11PeerA})
		res1Ch <- reqRes{tokens: toks, err: err}
	}()

	select {
	case <-deltaSeen:
	case <-time.After(2 * time.Second):
		t.Fatal("netmap delta delayed by in-flight relay token request")
	}

	if _, err := cli.RequestRelayTokens(ctx, testV11RelayID, []string{testV11PeerA}); !errors.Is(err, ErrRelayTokenRequestInFlight) {
		t.Fatalf("concurrent request = %v, want ErrRelayTokenRequestInFlight", err)
	}

	close(releaseReq1)
	res1 := <-res1Ch
	if res1.err != nil {
		t.Fatalf("request 1 failed: %v", res1.err)
	}
	if len(res1.tokens) != 2 {
		t.Fatalf("got %d tokens, want 2", len(res1.tokens))
	}
	if b, ok := res1.tokens[0].Bytes(); ok || len(b) != 0 {
		t.Fatal("refused peer did not return zero Token")
	}
	gotA, ok := res1.tokens[1].Bytes()
	if !ok || !bytes.Equal(gotA, rawA) {
		t.Fatal("peerA token mismatch")
	}
	var logBuf bytes.Buffer
	slog.New(slog.NewTextHandler(&logBuf, nil)).Info("tok", "token", res1.tokens[1])
	for _, out := range []string{fmt.Sprint(res1.tokens[1]), fmt.Sprintf("%+v", res1.tokens[1]), fmt.Sprintf("%#v", res1.tokens[1]), logBuf.String()} {
		if strings.Contains(out, string(rawA[:16])) {
			t.Fatalf("token leaked in output: %s", out)
		}
		if err := diag.ScanForSecretPatterns(context.Background(), strings.NewReader(out)); err != nil {
			t.Fatalf("secret scan failed: %v", err)
		}
	}
	res1.tokens[1].Zero()

	res2, err := cli.RequestRelayTokens(ctx, testV11RelayID, []string{testV11PeerA})
	if err != nil || len(res2) != 1 {
		t.Fatalf("request 2 failed: err=%v len=%d", err, len(res2))
	}
	res2[0].Zero()

	cancel()
	if err := <-done; err == nil {
		t.Fatal("canceled stream ended without an error")
	}

	reqMu.Lock()
	defer reqMu.Unlock()
	if len(reqIDs) != 2 || reqIDs[0] == 0 || reqIDs[1] <= reqIDs[0] {
		t.Fatalf("request IDs did not strictly increase: %v", reqIDs)
	}
}

func TestClient_RelayTokenRateLimitAndCloseAndUnsolicited(t *testing.T) {
	t.Run("rate_limit_10_per_65s", func(t *testing.T) {
		_, cancel := context.WithCancelCause(context.Background())
		defer cancel(nil)
		s := newRelayTokenSession(nil, cancel)
		start := time.Unix(1000, 0)
		for i := range RelayTokenRequestsMaxPerMinute {
			p, req, err := s.tryReserve(testV11RelayID, []string{testV11PeerA}, start.Add(time.Duration(i)*time.Second))
			if err != nil {
				t.Fatalf("request %d rejected: %v", i, err)
			}
			if req.RequestId != uint64(i+1) {
				t.Fatalf("request_id = %d, want %d", req.RequestId, i+1)
			}
			s.sendWG.Done()
			s.clearPending(p)
		}
		if _, _, err := s.tryReserve(testV11RelayID, []string{testV11PeerA}, start.Add(10*time.Second)); !errors.Is(err, ErrRelayTokenRateLimit) {
			t.Fatalf("11th request = %v, want ErrRelayTokenRateLimit", err)
		}
		if _, _, err := s.tryReserve(testV11RelayID, []string{testV11PeerA}, start.Add(relayTokenRateWindow-time.Nanosecond)); !errors.Is(err, ErrRelayTokenRateLimit) {
			t.Fatalf("request before the window ends = %v, want ErrRelayTokenRateLimit", err)
		}
		p, req, err := s.tryReserve(testV11RelayID, []string{testV11PeerA}, start.Add(relayTokenRateWindow))
		if err != nil || req.RequestId != 11 {
			t.Fatalf("request at the window end: req=%+v err=%v", req, err)
		}
		s.sendWG.Done()
		s.clearPending(p)
	})

	t.Run("unsolicited_response_ends_stream", func(t *testing.T) {
		_, cancel := context.WithCancelCause(context.Background())
		defer cancel(nil)
		s := newRelayTokenSession(nil, cancel)
		err := s.handleResponse(&controlv1.RelayTokenResponse{
			RequestId: 1,
			RelayId:   testV11RelayID,
			Results:   []*controlv1.RelayTokenResult{{DestNodeId: testV11PeerA}},
		})
		if !errors.Is(err, errUnexpectedRelayTokenResponse) {
			t.Fatalf("unsolicited response err = %v, want errUnexpectedRelayTokenResponse", err)
		}
	})

	t.Run("mismatched_response_notifies_and_errors", func(t *testing.T) {
		_, cancel := context.WithCancelCause(context.Background())
		defer cancel(nil)
		s := newRelayTokenSession(nil, cancel)
		p, req, err := s.tryReserve(testV11RelayID, []string{testV11PeerA}, time.Unix(1000, 0))
		if err != nil {
			t.Fatal(err)
		}
		s.sendWG.Done()
		resp := &controlv1.RelayTokenResponse{
			RequestId: req.RequestId + 1,
			RelayId:   testV11RelayID,
			Results:   []*controlv1.RelayTokenResult{{DestNodeId: testV11PeerA}},
		}
		if err := s.handleResponse(resp); !errors.Is(err, ErrInvalidRelayTokenResponse) {
			t.Fatalf("mismatched response err = %v, want ErrInvalidRelayTokenResponse", err)
		}
		reply := <-p.ch
		if !errors.Is(reply.err, ErrInvalidRelayTokenResponse) {
			t.Fatalf("waiter err = %v, want ErrInvalidRelayTokenResponse", reply.err)
		}
	})

	t.Run("malformed_short_token_rejected_and_zeros_prior", func(t *testing.T) {
		_, rawA := testSignRelayToken(t, 0x43, testV11RelayID, testV11NodeID, testV11PeerA, 0x30)
		_, cancel := context.WithCancelCause(context.Background())
		defer cancel(nil)
		s := newRelayTokenSession(nil, cancel)
		p, req, err := s.tryReserve(testV11RelayID, []string{testV11PeerA, testV11PeerB}, time.Unix(1000, 0))
		if err != nil {
			t.Fatal(err)
		}
		s.sendWG.Done()
		short := []byte{1, 2, 3, 4}
		resp := &controlv1.RelayTokenResponse{
			RequestId: req.RequestId,
			RelayId:   testV11RelayID,
			Results: []*controlv1.RelayTokenResult{
				{DestNodeId: testV11PeerA, Token: rawA},
				{DestNodeId: testV11PeerB, Token: short},
			},
		}
		if err := s.handleResponse(resp); !errors.Is(err, ErrInvalidRelayTokenResponse) {
			t.Fatalf("short token err = %v, want ErrInvalidRelayTokenResponse", err)
		}
		reply := <-p.ch
		if !errors.Is(reply.err, ErrInvalidRelayTokenResponse) {
			t.Fatalf("waiter err = %v, want ErrInvalidRelayTokenResponse", reply.err)
		}
		for i, b := range rawA {
			if b != 0 {
				t.Fatalf("rawA byte %d not zeroed on error", i)
			}
		}
		for i, b := range short {
			if b != 0 {
				t.Fatalf("short byte %d not zeroed on error", i)
			}
		}
	})

	t.Run("close_wakes_waiter_with_fixed_error", func(t *testing.T) {
		_, cancel := context.WithCancelCause(context.Background())
		defer cancel(nil)
		s := newRelayTokenSession(nil, cancel)
		p, _, err := s.tryReserve(testV11RelayID, []string{testV11PeerA}, time.Unix(1000, 0))
		if err != nil {
			t.Fatal(err)
		}
		s.sendWG.Done()
		s.closeAndWait(ErrRelayTokenStreamClosed)
		reply := <-p.ch
		if !errors.Is(reply.err, ErrRelayTokenStreamClosed) {
			t.Fatalf("waiter err = %v, want ErrRelayTokenStreamClosed", reply.err)
		}
	})

	t.Run("canceled_caller_keeps_stream_healthy_for_late_reply", func(t *testing.T) {
		_, rawA := testSignRelayToken(t, 0x42, testV11RelayID, testV11NodeID, testV11PeerA, 0x20)
		_, cancel := context.WithCancelCause(context.Background())
		defer cancel(nil)
		s := newRelayTokenSession(nil, cancel)
		p, req, err := s.tryReserve(testV11RelayID, []string{testV11PeerA}, time.Unix(1000, 0))
		if err != nil {
			t.Fatal(err)
		}
		s.sendWG.Done()
		s.markCanceled(p)
		resp := &controlv1.RelayTokenResponse{
			RequestId: req.RequestId,
			RelayId:   testV11RelayID,
			Results:   []*controlv1.RelayTokenResult{{DestNodeId: testV11PeerA, Token: rawA}},
		}
		if err := s.handleResponse(resp); err != nil {
			t.Fatalf("late reply after cancel killed stream: %v", err)
		}
		for i, b := range rawA {
			if b != 0 {
				t.Fatalf("late reply raw token byte %d not zeroed", i)
			}
		}
		p2, req2, err := s.tryReserve(testV11RelayID, []string{testV11PeerA}, time.Unix(1001, 0))
		if err != nil || req2.RequestId != 2 {
			t.Fatalf("follow-up request failed: req=%+v err=%v", req2, err)
		}
		s.sendWG.Done()
		s.clearPending(p2)
	})
}
