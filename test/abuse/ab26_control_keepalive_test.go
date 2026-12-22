package abuse

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"log"
	"log/slog"
	"net"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentctl "github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/mem"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// ab26OverrideCodec lets a loopback TLS 1.3 gRPC endpoint inject raw wire bytes
// (for nonempty, malformed, duplicate, dual-oneof, or oversized Keepalive frames
// that BoundedCodec refuses to marshal), while encoding normal handshake frames
// with standard protobuf (AB-26, AB-04).
type ab26OverrideCodec struct {
	mu           sync.Mutex
	nextOutbound []byte
}

func (*ab26OverrideCodec) Name() string { return "proto" }

func (c *ab26OverrideCodec) setNextOutbound(raw []byte) {
	c.mu.Lock()
	c.nextOutbound = append([]byte(nil), raw...)
	c.mu.Unlock()
}

func (c *ab26OverrideCodec) Marshal(v any) (mem.BufferSlice, error) {
	c.mu.Lock()
	override := c.nextOutbound
	c.nextOutbound = nil
	c.mu.Unlock()
	if override != nil {
		return mem.BufferSlice{mem.SliceBuffer(override)}, nil
	}
	msg, ok := v.(proto.Message)
	if !ok {
		return nil, errors.New("ab26 override codec: unsupported message type")
	}
	raw, err := proto.Marshal(msg)
	if err != nil {
		return nil, err
	}
	return mem.BufferSlice{mem.SliceBuffer(raw)}, nil
}

func (*ab26OverrideCodec) Unmarshal(data mem.BufferSlice, v any) error {
	msg, ok := v.(proto.Message)
	if !ok {
		return errors.New("ab26 override codec: unsupported target type")
	}
	return proto.Unmarshal(data.Materialize(), msg)
}

func startAB26OverrideServer(t *testing.T, pki abPKI, codec *ab26OverrideCodec, service controlv1.ControlServiceServer) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(&tls.Config{
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{pki.serverCert},
			NextProtos:   []string{"h2"},
		})),
		grpc.ForceServerCodecV2(codec),
	)
	controlv1.RegisterControlServiceServer(srv, service)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		srv.Stop()
		_ = ln.Close()
		<-done
	})
	return ln.Addr().String()
}

type ab26ScriptServer struct {
	controlv1.UnimplementedControlServiceServer
	handler func(grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error
}

func (s *ab26ScriptServer) Connect(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
	return s.handler(stream)
}

func ab26DialRawClientWithCodec(t *testing.T, addr string, pki abPKI, serverName string, codec *ab26OverrideCodec) controlv1.ControlServiceClient {
	t.Helper()
	cc, err := grpc.NewClient(
		"passthrough:///"+addr,
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			MinVersion: tls.VersionTLS13,
			MaxVersion: tls.VersionTLS13,
			RootCAs:    pki.caPool,
			ServerName: serverName,
			NextProtos: []string{"h2"},
		})),
		grpc.WithDefaultCallOptions(
			grpc.ForceCodecV2(codec),
			grpc.MaxCallRecvMsgSize(4<<20),
			grpc.MaxCallSendMsgSize(4<<20),
		),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cc.Close() })
	return controlv1.NewControlServiceClient(cc)
}

func ab26KeepaliveMsg() *controlv1.ControllerMessage {
	return &controlv1.ControllerMessage{
		Payload: &controlv1.ControllerMessage_Keepalive{Keepalive: &controlv1.Keepalive{}},
	}
}

type ab26CountingNetmap struct {
	inner     agentctl.NetmapHandler
	callCount atomic.Int64
	mu        sync.Mutex
	seenSeq   map[uint64]chan struct{}
}

func newAB26CountingNetmap(inner agentctl.NetmapHandler, waitSeqs ...uint64) *ab26CountingNetmap {
	seen := make(map[uint64]chan struct{}, len(waitSeqs))
	for _, seq := range waitSeqs {
		seen[seq] = make(chan struct{})
	}
	return &ab26CountingNetmap{inner: inner, seenSeq: seen}
}

func (h *ab26CountingNetmap) BuildSubscribeRequest(ctx context.Context, ver controlproto.ProtocolVersion) (*controlv1.SubscribeNetmapRequest, error) {
	if h.inner != nil {
		return h.inner.BuildSubscribeRequest(ctx, ver)
	}
	return &controlv1.SubscribeNetmapRequest{ProtocolMajor: ver.Major, ProtocolMinor: ver.Minor}, nil
}

func (h *ab26CountingNetmap) HandleNetmap(ctx context.Context, env *controlv1.NetmapEnvelope) error {
	h.callCount.Add(1)
	if h.inner != nil {
		if err := h.inner.HandleNetmap(ctx, env); err != nil {
			return err
		}
	}
	seq := env.GetSeq()
	h.mu.Lock()
	ch, ok := h.seenSeq[seq]
	if ok {
		delete(h.seenSeq, seq)
	}
	h.mu.Unlock()
	if ok {
		close(ch)
	}
	return nil
}

func (h *ab26CountingNetmap) waitSeq(seq uint64, timeout time.Duration) error {
	h.mu.Lock()
	ch, ok := h.seenSeq[seq]
	h.mu.Unlock()
	if !ok {
		return nil
	}
	select {
	case <-ch:
		return nil
	case <-time.After(timeout):
		return errors.New("timed out waiting for netmap seq")
	}
}

type ab26LockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *ab26LockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *ab26LockedBuffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Len()
}

func (b *ab26LockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func ab26NewAgentClient(t *testing.T, addr string, pki abPKI, netID, nodeID string, nm agentctl.NetmapHandler, observer func(agentctl.ClientStatus)) *agentctl.Client {
	t.Helper()
	cli, err := agentctl.NewClient(agentctl.ClientConfig{
		ControllerURL: "https://" + addr,
		RootCAs:       pki.caPool,
		DialTimeout:   2 * time.Second,
		Authenticator: newMockAgentAuth(t, netID, nodeID),
		NetmapHandler: nm,
		StateObserver: observer,
	})
	if err != nil {
		t.Fatal(err)
	}
	return cli
}

// TestAB26_ControlKeepalive_EmptyPayloadAndWrapperBounds_Wire extends the
// existing decoder-only TestAB26_ControlKeepalive_EmptyPayloadAndWrapperBounds
// (in ab_keepalive_bounds_test.go) over a real loopback TLS 1.3 gRPC stream,
// proving the real agent Client closes on nonempty, malformed, duplicate,
// dual-oneof, and oversized Keepalive frames, and the real transport.Server
// rejects controller-only field 6 from an agent (AB-26, AB-04, ADR-046, ADR-139).
func TestAB26_ControlKeepalive_EmptyPayloadAndWrapperBounds_Wire(t *testing.T) {
	emptyKA := protowire.AppendBytes(protowire.AppendTag(nil, 6, protowire.BytesType), nil)
	nonemptyInner := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), 1)
	nonemptyKA := protowire.AppendBytes(protowire.AppendTag(nil, 6, protowire.BytesType), nonemptyInner)
	malformedInner := protowire.AppendBytes(protowire.AppendTag(nil, 6, protowire.BytesType), []byte{0x0b}) // start-group tag
	outerUnknown := append(append([]byte(nil), emptyKA...), protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 1)...)
	dupKeepalive := append(append([]byte(nil), emptyKA...), emptyKA...)

	snapBytes, err := proto.Marshal(&controlv1.ControllerMessage{
		Payload: &controlv1.ControllerMessage_Netmap{Netmap: makeValidSnapshot(abCtrlNetUUID, abCtrlNodeUUID, 1)},
	})
	if err != nil {
		t.Fatal(err)
	}
	dualOneof := append(append([]byte(nil), emptyKA...), snapBytes...)

	oversized := make([]byte, controlproto.MaxControlMessageBytes+1)
	copy(oversized, emptyKA)
	oversized[len(emptyKA)] = 0x08 // trailing unexpected field padding past 1 MiB

	pki := newSyntheticPKI(t, "controller.test")
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{name: "nonempty_keepalive", raw: nonemptyKA},
		{name: "malformed_keepalive", raw: malformedInner},
		{name: "unknown_wrapper_field", raw: outerUnknown},
		{name: "duplicate_keepalive", raw: dupKeepalive},
		{name: "dual_oneof_with_netmap", raw: dualOneof},
		{name: "oversized_wrapper", raw: oversized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			codec := &ab26OverrideCodec{}
			flow := &compatKeepaliveFlow{subscribed: make(chan bool, 1)}
			nm := newAB26CountingNetmap(nil, 1)
			addr := startAB26OverrideServer(t, pki, codec, &compatLegacyServer{
				flow: flow,
				script: func(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
					if err := stream.Send(&controlv1.ControllerMessage{
						Payload: &controlv1.ControllerMessage_Netmap{Netmap: makeValidSnapshot(abCtrlNetUUID, abCtrlNodeUUID, 1)},
					}); err != nil {
						return err
					}
					if err := nm.waitSeq(1, 2*time.Second); err != nil {
						return err
					}
					codec.setNextOutbound(tc.raw)
					// Placeholder satisfies static type; ab26OverrideCodec replaces the wire bytes.
					_ = stream.Send(ab26KeepaliveMsg())
					<-stream.Context().Done()
					return nil
				},
			})
			cli := ab26NewAgentClient(t, addr, pki, abCtrlNetUUID, abCtrlNodeUUID, nm, nil)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			runErr := cli.DialAndRunOnce(ctx)
			if runErr == nil || errors.Is(runErr, context.DeadlineExceeded) {
				t.Fatalf("client did not close on %s: err=%v", tc.name, runErr)
			}
			if got := nm.callCount.Load(); got != 1 {
				t.Fatalf("HandleNetmap called %d times on %s, want 1", got, tc.name)
			}
		})
	}

	// Client->server direction against the real transport.Server: field 6 is
	// controller-only and must close the stream without invoking NetmapStreamer.
	t.Run("controller_rejects_agent_keepalive_field", func(t *testing.T) {
		var streamerCalls atomic.Int64
		_, ln := startABServer(t, transport.ServerConfig{
			Certificates:     []tls.Certificate{pki.serverCert},
			ChallengeHandler: newMockChallengeHandler(abCtrlNodeUUID),
			NetmapStreamer: &mockNetmapStreamer{
				onSubscribe: func(_ context.Context, session *transport.AuthenticatedSession, sender *transport.SubscriberSender) error {
					streamerCalls.Add(1)
					return sender.Send(makeValidSnapshot(session.NetworkID, session.NodeID, 1))
				},
			},
		})
		codec := &ab26OverrideCodec{}
		rawClient := ab26DialRawClientWithCodec(t, ln.Addr().String(), pki, "controller.test", codec)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		stream, err := rawClient.Connect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		authenticateRawStream(t, stream, newMockAgentAuth(t, abCtrlNetUUID, abCtrlNodeUUID))
		codec.setNextOutbound(emptyKA)
		_ = stream.Send(&controlv1.AgentMessage{
			Payload: &controlv1.AgentMessage_NetmapRequest{
				NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 0},
			},
		})
		if _, recvErr := stream.Recv(); status.Code(recvErr) == codes.OK {
			t.Fatal("controller accepted AgentMessage carrying keepalive field 6")
		}
		if got := streamerCalls.Load(); got != 0 {
			t.Fatalf("NetmapStreamer called %d times on invalid AgentMessage", got)
		}
	})
}

// TestAB26_ControlKeepalive_AgentRateCapAndOrdering_Wire complements the
// existing TestAB26_ControlKeepalive_AgentRateCapAndOrdering (in
// ab_keepalive_bounds_test.go) by checking AttemptCategory, before-hello
// rejection, and proving the first six keepalives keep the stream open until
// the seventh within 60 seconds closes it with keepalive_cap (AB-26, ADR-139).
func TestAB26_ControlKeepalive_AgentRateCapAndOrdering_Wire(t *testing.T) {
	pki := newSyntheticPKI(t, "controller.test")

	t.Run("before_hello", func(t *testing.T) {
		nm := newAB26CountingNetmap(nil)
		addr := startAB26OverrideServer(t, pki, &ab26OverrideCodec{}, &ab26ScriptServer{
			handler: func(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
				if _, err := stream.Recv(); err != nil {
					return err
				}
				_ = stream.Send(ab26KeepaliveMsg())
				<-stream.Context().Done()
				return nil
			},
		})
		cli := ab26NewAgentClient(t, addr, pki, abCtrlNetUUID, abCtrlNodeUUID, nm, nil)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		err := cli.DialAndRunOnce(ctx)
		if err == nil || errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("client did not close on keepalive before hello: err=%v", err)
		}
		if got := agentctl.AttemptCategory(err); got == "version_refused" {
			t.Fatalf("AttemptCategory = %q, must not classify keepalive as version_refused", got)
		}
		if nm.callCount.Load() != 0 {
			t.Fatalf("HandleNetmap called %d times before hello", nm.callCount.Load())
		}
	})

	t.Run("before_first_netmap", func(t *testing.T) {
		flow := &compatKeepaliveFlow{subscribed: make(chan bool, 1)}
		nm := newAB26CountingNetmap(nil)
		addr := startCompatServiceServer(t, pki, &compatLegacyServer{
			flow: flow,
			script: func(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
				_ = stream.Send(ab26KeepaliveMsg())
				// Wait for client-initiated closure rather than ending the RPC early.
				<-stream.Context().Done()
				return nil
			},
		})
		cli := ab26NewAgentClient(t, addr, pki, abCtrlNetUUID, abCtrlNodeUUID, nm, nil)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		err := cli.DialAndRunOnce(ctx)
		if err == nil || errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("client did not close on keepalive before initial snapshot: err=%v", err)
		}
		if got := agentctl.AttemptCategory(err); got == "keepalive_cap" {
			t.Fatalf("early keepalive misclassified as %q", got)
		}
		if nm.callCount.Load() != 0 {
			t.Fatalf("HandleNetmap called %d times on early keepalive", nm.callCount.Load())
		}
		if optedIn := <-flow.subscribed; !optedIn {
			t.Fatal("agent did not set accepts_keepalive after proof")
		}
	})

	t.Run("six_accepted_seventh_closes_with_keepalive_cap", func(t *testing.T) {
		flow := &compatKeepaliveFlow{subscribed: make(chan bool, 1)}
		nm := newAB26CountingNetmap(nil, 1, 2)
		addr := startCompatServiceServer(t, pki, &compatLegacyServer{
			flow: flow,
			script: func(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
				if err := stream.Send(&controlv1.ControllerMessage{
					Payload: &controlv1.ControllerMessage_Netmap{Netmap: makeValidSnapshot(abCtrlNetUUID, abCtrlNodeUUID, 1)},
				}); err != nil {
					return err
				}
				if err := nm.waitSeq(1, 2*time.Second); err != nil {
					return err
				}
				for i := 0; i < controlproto.KeepaliveAgentMaxPerMinute; i++ {
					if err := stream.Send(ab26KeepaliveMsg()); err != nil {
						return err
					}
				}
				// A follow-up snapshot proves the stream remained open after all six keepalives.
				if err := stream.Send(&controlv1.ControllerMessage{
					Payload: &controlv1.ControllerMessage_Netmap{Netmap: makeValidSnapshot(abCtrlNetUUID, abCtrlNodeUUID, 2)},
				}); err != nil {
					return err
				}
				if err := nm.waitSeq(2, 2*time.Second); err != nil {
					return err
				}
				// Seventh keepalive inside the 60s window must close the agent stream.
				_ = stream.Send(ab26KeepaliveMsg())
				<-stream.Context().Done()
				return nil
			},
		})
		cli := ab26NewAgentClient(t, addr, pki, abCtrlNetUUID, abCtrlNodeUUID, nm, nil)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		err := cli.DialAndRunOnce(ctx)
		if err == nil {
			t.Fatal("client did not close on seventh keepalive within 60 seconds")
		}
		if got := agentctl.AttemptCategory(err); got != "keepalive_cap" {
			t.Fatalf("AttemptCategory = %q, want keepalive_cap (err=%v)", got, err)
		}
		if got := nm.callCount.Load(); got != 2 {
			t.Fatalf("HandleNetmap called %d times, want 2 (snapshots seq=1 and seq=2 only)", got)
		}
	})
}

// TestAB26_ControlKeepalive_OptInIdleQueueAndDeadline verifies opt-out silence,
// post-proof agent opt-in with idle keepalive continuity, and bounded queue
// overflow on a slow opted-in subscriber over real loopback TLS 1.3 gRPC.
// Note: transport.ServerConfig does not expose KeepaliveInterval or a clock
// injector to package abuse, so idle-interval delivery is modeled with a server
// sending the Keepalive directly rather than sleeping 30s (AB-26, AB-05, ADR-139).
func TestAB26_ControlKeepalive_OptInIdleQueueAndDeadline(t *testing.T) {
	pki := newSyntheticPKI(t, "controller.test")

	t.Run("opt_out_receives_no_keepalive", func(t *testing.T) {
		adm := transport.NewAdmissionController(nil)
		_, ln := startABServer(t, transport.ServerConfig{
			Certificates:     []tls.Certificate{pki.serverCert},
			Admission:        adm,
			ChallengeHandler: newMockChallengeHandler(abCtrlNodeUUID),
			NetmapStreamer:   &mockNetmapStreamer{},
		})
		_, client := dialABControlClient(t, ln.Addr().String(), pki.caPool, "controller.test")
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		stream, err := client.Connect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		authenticateRawStream(t, stream, newMockAgentAuth(t, abCtrlNetUUID, abCtrlNodeUUID))
		if err := stream.Send(&controlv1.AgentMessage{
			Payload: &controlv1.AgentMessage_NetmapRequest{
				NetmapRequest: &controlv1.SubscribeNetmapRequest{
					ProtocolMajor:    1,
					ProtocolMinor:    0,
					AcceptsKeepalive: false,
				},
			},
		}); err != nil {
			t.Fatal(err)
		}
		first, err := stream.Recv()
		if err != nil || first.GetNetmap().GetSnapshot() == nil {
			t.Fatalf("expected initial snapshot, got msg=%v err=%v", first, err)
		}

		// Bounded short wait: ServerConfig cannot shorten the 30s KeepaliveInterval.
		recvCh := make(chan *controlv1.ControllerMessage, 1)
		errCh := make(chan error, 1)
		go func() {
			msg, rErr := stream.Recv()
			if rErr != nil {
				errCh <- rErr
				return
			}
			recvCh <- msg
		}()
		select {
		case msg := <-recvCh:
			t.Fatalf("opt-out stream unexpectedly received message: %v", msg)
		case rErr := <-errCh:
			t.Fatalf("opt-out stream closed unexpectedly: %v", rErr)
		case <-time.After(150 * time.Millisecond):
		}
		cancel()
		_ = stream.CloseSend()
		if snap := adm.Snapshot(); snap.KeepaliveSent != 0 || snap.KeepaliveSkipped != 0 {
			t.Fatalf("opt-out stream mutated keepalive counters: sent=%d skipped=%d", snap.KeepaliveSent, snap.KeepaliveSkipped)
		}
	})

	t.Run("opted_in_idle_stream_accepts_keepalive_after_snapshot", func(t *testing.T) {
		flow := &compatKeepaliveFlow{subscribed: make(chan bool, 1)}
		nm := newAB26CountingNetmap(nil, 1, 2)
		addr := startCompatServiceServer(t, pki, &compatLegacyServer{
			flow: flow,
			script: func(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
				if err := stream.Send(&controlv1.ControllerMessage{
					Payload: &controlv1.ControllerMessage_Netmap{Netmap: makeValidSnapshot(abCtrlNetUUID, abCtrlNodeUUID, 1)},
				}); err != nil {
					return err
				}
				if err := nm.waitSeq(1, 2*time.Second); err != nil {
					return err
				}
				if err := stream.Send(ab26KeepaliveMsg()); err != nil {
					return err
				}
				if err := stream.Send(&controlv1.ControllerMessage{
					Payload: &controlv1.ControllerMessage_Netmap{Netmap: makeValidSnapshot(abCtrlNetUUID, abCtrlNodeUUID, 2)},
				}); err != nil {
					return err
				}
				if err := nm.waitSeq(2, 2*time.Second); err != nil {
					return err
				}
				<-stream.Context().Done()
				return nil
			},
		})
		cli := ab26NewAgentClient(t, addr, pki, abCtrlNetUUID, abCtrlNodeUUID, nm, nil)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		errCh := make(chan error, 1)
		go func() { errCh <- cli.DialAndRunOnce(ctx) }()
		if err := nm.waitSeq(2, 2*time.Second); err != nil {
			cancel()
			t.Fatalf("did not receive seq=2 after keepalive: %v (client err=%v)", err, <-errCh)
		}
		cancel()
		if err := <-errCh; err != nil && !errors.Is(err, context.Canceled) && status.Code(err) != codes.Canceled {
			t.Fatalf("opted-in idle stream ended unexpectedly: %v", err)
		}
		if optedIn := <-flow.subscribed; !optedIn {
			t.Fatal("real agent Client did not set accepts_keepalive=true after proof")
		}
		if got := nm.callCount.Load(); got != 2 {
			t.Fatalf("HandleNetmap called %d times, want 2", got)
		}
	})

	t.Run("slow_opted_in_subscriber_hits_queue_bound", func(t *testing.T) {
		adm := transport.NewAdmissionController(nil)
		var overflowed atomic.Bool
		_, ln := startABServer(t, transport.ServerConfig{
			Certificates:     []tls.Certificate{pki.serverCert},
			Admission:        adm,
			WriteDeadline:    150 * time.Millisecond,
			ChallengeHandler: newMockChallengeHandler(abCtrlNodeUUID),
			NetmapStreamer: &mockNetmapStreamer{
				onSubscribe: func(ctx context.Context, session *transport.AuthenticatedSession, sender *transport.SubscriberSender) error {
					if session.NodeID == abCtrlNodeUUID {
						for seq := uint64(1); seq <= 20000; seq++ {
							if err := sender.Send(makeValidSnapshot(session.NetworkID, session.NodeID, seq)); err != nil {
								overflowed.Store(true)
								return err
							}
						}
						<-ctx.Done()
						return nil
					}
					if err := sender.Send(makeValidSnapshot(session.NetworkID, session.NodeID, 1)); err != nil {
						return err
					}
					<-ctx.Done()
					return nil
				},
			},
		})
		_, client := dialABControlClient(t, ln.Addr().String(), pki.caPool, "controller.test")
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		slow, err := client.Connect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		authenticateRawStream(t, slow, newMockAgentAuth(t, abCtrlNetUUID, abCtrlNodeUUID))
		if err := slow.Send(&controlv1.AgentMessage{
			Payload: &controlv1.AgentMessage_NetmapRequest{
				NetmapRequest: &controlv1.SubscribeNetmapRequest{
					ProtocolMajor:    1,
					ProtocolMinor:    0,
					AcceptsKeepalive: true,
				},
			},
		}); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && !overflowed.Load() {
			time.Sleep(10 * time.Millisecond)
		}
		if !overflowed.Load() {
			t.Fatal("slow opted-in subscriber did not hit queue bound")
		}
		_ = slow.CloseSend()
		snap := adm.Snapshot()
		if snap.QueueOverflowClosed == 0 {
			t.Fatalf("QueueOverflowClosed = %d, want >= 1", snap.QueueOverflowClosed)
		}
		if snap.KeepaliveSent != 0 {
			t.Fatalf("KeepaliveSent = %d during queue overflow, want 0", snap.KeepaliveSent)
		}

		// Healthy opted-in peer on the same server still receives its initial snapshot.
		healthy, err := client.Connect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		authenticateRawStream(t, healthy, newMockAgentAuth(t, abCtrlNetUUID, abCtrlPeerUUID))
		if err := healthy.Send(&controlv1.AgentMessage{
			Payload: &controlv1.AgentMessage_NetmapRequest{
				NetmapRequest: &controlv1.SubscribeNetmapRequest{
					ProtocolMajor:    1,
					ProtocolMinor:    0,
					AcceptsKeepalive: true,
				},
			},
		}); err != nil {
			t.Fatal(err)
		}
		msg, err := healthy.Recv()
		if err != nil || msg.GetNetmap().GetSnapshot() == nil {
			t.Fatalf("healthy subscriber failed after slow overflow: msg=%v err=%v", msg, err)
		}
		_ = healthy.CloseSend()
	})
}

// TestAB26_ControlKeepalive_NoStateChangeOrPerMessageLog_Wire verifies over a real
// loopback TLS 1.3 gRPC connection wired to the real agent Client, netmap
// Receiver, and Installer that accepted Keepalives change no handler call
// count, view, lease, gate, or client status, and write no log line per message
// (AB-26, AB-21, ADR-139, ADR-045).
func TestAB26_ControlKeepalive_NoStateChangeOrPerMessageLog_Wire(t *testing.T) {
	var stdLogBuf ab26LockedBuffer
	prevWriter := log.Writer()
	log.SetOutput(&stdLogBuf)
	t.Cleanup(func() { log.SetOutput(prevWriter) })

	var slogBuf ab26LockedBuffer
	prevSlog := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&slogBuf, nil)))
	t.Cleanup(func() { slog.SetDefault(prevSlog) })

	clk := newABRuntimeClock(1000)
	f := &abRuntimeFilter{}
	d := &abRuntimeDataplane{}
	s := &abRuntimeStore{}
	inst := newABRuntimeInstaller(t, f, d, s, clk)
	if err := inst.Start(context.Background(), abRuntimeMachinePub()); err != nil {
		t.Fatal(err)
	}
	recv := newABRuntimeReceiver(t, inst, clk)
	nm := newAB26CountingNetmap(recv, 1)

	var stateMu sync.Mutex
	var states []agentctl.ClientStatus
	recordState := func(st agentctl.ClientStatus) {
		stateMu.Lock()
		states = append(states, st)
		stateMu.Unlock()
	}

	var (
		beforeCalls      int64
		beforeRecvStatus = recv.Status()
		beforeInstStatus = inst.Status()
		beforePeers      = recv.AuthorizedPeers()
		beforeGateOpen   bool
		beforeStateCount int
		beforeStdLogLen  int
		beforeSlogLen    int
		snapshotTaken    atomic.Bool
	)

	pki := newSyntheticPKI(t, "controller.test")
	flow := &compatKeepaliveFlow{subscribed: make(chan bool, 1)}
	snap := abRuntimeSnapshot(1, 1, 1, 1000, 1000+3600-300, 1000+3600)
	addr := startCompatServiceServer(t, pki, &compatLegacyServer{
		flow: flow,
		script: func(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
			if err := stream.Send(&controlv1.ControllerMessage{
				Payload: &controlv1.ControllerMessage_Netmap{Netmap: snap},
			}); err != nil {
				return err
			}
			if err := nm.waitSeq(1, 2*time.Second); err != nil {
				return err
			}

			beforeCalls = nm.callCount.Load()
			beforeRecvStatus = recv.Status()
			beforeInstStatus = inst.Status()
			beforePeers = recv.AuthorizedPeers()
			beforeGateOpen = f.isOpen()
			stateMu.Lock()
			beforeStateCount = len(states)
			stateMu.Unlock()
			beforeStdLogLen = stdLogBuf.Len()
			beforeSlogLen = slogBuf.Len()
			snapshotTaken.Store(true)

			// Send 6 accepted keepalives, then a 7th to force closure and prove
			// the client processed all 6 before exiting (no sleep needed).
			for i := 0; i < controlproto.KeepaliveAgentMaxPerMinute+1; i++ {
				_ = stream.Send(ab26KeepaliveMsg())
			}
			<-stream.Context().Done()
			return nil
		},
	})

	cli := ab26NewAgentClient(t, addr, pki, abRuntimeNetUUID, abRuntimeNodeUUID, nm, recordState)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	runErr := cli.DialAndRunOnce(ctx)
	if !snapshotTaken.Load() {
		t.Fatalf("baseline snapshot was not installed before keepalives: err=%v", runErr)
	}
	if optedIn := <-flow.subscribed; !optedIn {
		t.Fatal("real agent Client did not set accepts_keepalive")
	}
	if got := agentctl.AttemptCategory(runErr); got != "keepalive_cap" {
		t.Fatalf("AttemptCategory = %q, want keepalive_cap (err=%v)", got, runErr)
	}
	if !beforeGateOpen {
		t.Fatal("expected gate to be open after initial snapshot")
	}
	if got := nm.callCount.Load(); got != beforeCalls {
		t.Fatalf("HandleNetmap count changed across keepalives: got %d, want %d", got, beforeCalls)
	}
	if got := recv.Status(); got != beforeRecvStatus {
		t.Fatalf("receiver status changed across keepalives: got %+v, want %+v", got, beforeRecvStatus)
	}
	if got := recv.AuthorizedPeers(); !reflect.DeepEqual(got, beforePeers) {
		t.Fatalf("authorized peers changed across keepalives: got %+v, want %+v", got, beforePeers)
	}
	if got := inst.Status(); !reflect.DeepEqual(got, beforeInstStatus) {
		t.Fatalf("installer status changed across keepalives: got %+v, want %+v", got, beforeInstStatus)
	}
	if got := f.isOpen(); got != beforeGateOpen {
		t.Fatalf("gate open state changed across keepalives: got %v, want %v", got, beforeGateOpen)
	}
	stateMu.Lock()
	afterStateCount := len(states)
	stateMu.Unlock()
	if afterStateCount != beforeStateCount {
		t.Fatalf("client status observer invoked %d times across keepalives", afterStateCount-beforeStateCount)
	}
	if got := stdLogBuf.Len(); got != beforeStdLogLen {
		t.Fatalf("stdlib log emitted %d bytes across keepalives: %q", got-beforeStdLogLen, stdLogBuf.String()[beforeStdLogLen:])
	}
	if got := slogBuf.Len(); got != beforeSlogLen {
		t.Fatalf("slog emitted %d bytes across keepalives: %q", got-beforeSlogLen, slogBuf.String()[beforeSlogLen:])
	}

	// ADR-139/AB-13: keepalives must never extend the offline lease; advancing
	// past LeaseExpiresUnixS still closes the gate.
	clk.advance(3600 * time.Second)
	if recv.CheckLease(context.Background()) {
		t.Fatal("lease stayed valid after advancing past expiry")
	}
	if f.isOpen() || inst.Status().GateOpen {
		t.Fatal("gate remained open after lease expiry")
	}
}
