package transport

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type agentStream = grpc.BidiStreamingClient[controlv1.AgentMessage, controlv1.ControllerMessage]

type stubDisco struct {
	mu      sync.Mutex
	setKey  func(ctx context.Context, node store.ID, key [32]byte) (bool, error)
	visible bool
}

func (d *stubDisco) SetDiscoKey(ctx context.Context, _, node store.ID, key [32]byte) (bool, error) {
	return d.setKey(ctx, node, key)
}

func (d *stubDisco) MutuallyVisible(_, _, _ store.ID) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.visible
}

func (d *stubDisco) setVisible(v bool) {
	d.mu.Lock()
	d.visible = v
	d.mu.Unlock()
}

// nodeHandler authenticates each stream as the next node ID in ids.
type nodeHandler struct {
	stubChallengeHandler
	ids chan string
}

func (h *nodeHandler) VerifyAndConsumeProof(ctx context.Context, in VerifyProofInput, gate ProofAdmissionGate) (*AuthenticatedSession, error) {
	session, err := h.stubChallengeHandler.VerifyAndConsumeProof(ctx, in, gate)
	if err == nil {
		session.NodeID = <-h.ids
	}
	return session, err
}

type discoHarness struct {
	t      *testing.T
	ctx    context.Context
	client controlv1.ControlServiceClient
	ids    chan string
	clock  *fakeClock
	logs   *bytes.Buffer
}

// snapshotStreamer sends one snapshot to the authenticated node and then waits.
func snapshotStreamer() NetmapStreamer {
	return &stubNetmapStreamer{fn: func(ctx context.Context, session *AuthenticatedSession, _ *controlv1.SubscribeNetmapRequest, sender *SubscriberSender) error {
		env := makeSnapshotEnv(session.SelectedVersion.Minor, 1770086400, nil)
		env.RecipientNodeId = session.NodeID
		env.GetSnapshot().Self.NodeId = session.NodeID
		if err := sender.Send(env); err != nil {
			return err
		}
		<-ctx.Done()
		return nil
	}}
}

func newDiscoHarness(t *testing.T, disco DiscoService) *discoHarness {
	t.Helper()
	h := &discoHarness{t: t, ids: make(chan string, 4), clock: newFakeClock()}
	_, h.client, h.logs = startTestServer(t, ServerConfig{
		ChallengeHandler: &nodeHandler{ids: h.ids},
		Now:              h.clock.Now,
		Disco:            disco,
		NetmapStreamer:   snapshotStreamer(),
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	h.ctx = ctx
	return h
}

func (h *discoHarness) subscribe(nodeID string, minor uint32) agentStream {
	h.t.Helper()
	h.ids <- nodeID
	stream, err := h.client.Connect(h.ctx)
	if err != nil {
		h.t.Fatal(err)
	}
	doHandshake(h.t, stream, 0, minor)
	if err := stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_NetmapRequest{
		NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: minor},
	}}); err != nil {
		h.t.Fatal(err)
	}
	if msg, err := stream.Recv(); err != nil || msg.GetNetmap() == nil {
		h.t.Fatalf("first snapshot = %v, %v", msg, err)
	}
	return stream
}

func setKeyMessage(fill byte) *controlv1.AgentMessage {
	return &controlv1.AgentMessage{Payload: &controlv1.AgentMessage_SetDiscoKey{
		SetDiscoKey: &controlv1.SetDiscoKeyRequest{DiscoPublicKey: bytes.Repeat([]byte{fill}, controlproto.DiscoPublicKeySize)},
	}}
}

func callMessage(target string) *controlv1.AgentMessage {
	return &controlv1.AgentMessage{Payload: &controlv1.AgentMessage_CallMeMaybeRequest{
		CallMeMaybeRequest: &controlv1.CallMeMaybeRequest{TargetNodeId: target},
	}}
}

func exchange(t *testing.T, stream agentStream, msg *controlv1.AgentMessage) *controlv1.ControllerMessage {
	t.Helper()
	if err := stream.Send(msg); err != nil {
		t.Fatalf("send: %v", err)
	}
	got, err := stream.Recv()
	if err != nil {
		t.Fatalf("recv: %v", err)
	}
	return got
}

func call(t *testing.T, stream agentStream, target string) {
	t.Helper()
	if got := exchange(t, stream, callMessage(target)); got.GetCallMeMaybeResponse() == nil {
		t.Fatalf("call-me-maybe answer = %v", got)
	}
}

func wantClosed(t *testing.T, stream agentStream, want codes.Code) {
	t.Helper()
	for {
		if _, err := stream.Recv(); err != nil {
			if status.Code(err) != want {
				t.Fatalf("stream ended with %v, want %v", err, want)
			}
			return
		}
	}
}

// A refused key must leave the stream open: closing it would take the tunnel
// down over a key that only path discovery needs (ADR-173).
func TestTransport_SetDiscoKeyAnswersKeepStreamOpen(t *testing.T) {
	seen := make(chan store.ID, 3)
	const canary = "synthetic store failure"
	h := newDiscoHarness(t, &stubDisco{setKey: func(_ context.Context, node store.ID, key [32]byte) (bool, error) {
		seen <- node
		switch key[0] {
		case 0x41:
			return true, nil
		case 0x42:
			return false, nil
		}
		return true, errors.New(canary)
	}})
	stream := h.subscribe(p11NodeID, 1)
	for _, tc := range []struct {
		fill byte
		want bool
	}{{0x41, true}, {0x42, false}, {0x43, false}} {
		resp := exchange(t, stream, setKeyMessage(tc.fill)).GetSetDiscoKeyResponse()
		if resp == nil || resp.GetAccepted() != tc.want {
			t.Fatalf("key %#x answer = %v, want accepted=%v", tc.fill, resp, tc.want)
		}
		if node := <-seen; node.String() != p11NodeID {
			t.Fatalf("key stored for %s, want the authenticated node", node)
		}
	}
	if bytes.Contains(h.logs.Bytes(), []byte(canary)) {
		t.Fatal("store error reached the log")
	}
}

func TestTransport_DiscoWithoutServiceRefusesQuietly(t *testing.T) {
	h := newDiscoHarness(t, nil)
	stream := h.subscribe(p11NodeID, 1)
	if resp := exchange(t, stream, setKeyMessage(0x41)).GetSetDiscoKeyResponse(); resp == nil || resp.GetAccepted() {
		t.Fatalf("answer without a service = %v", resp)
	}
	call(t, stream, p11PeerID)
}

func TestTransport_DiscoMessagesClosedOnProtocol10(t *testing.T) {
	h := newDiscoHarness(t, &stubDisco{visible: true, setKey: func(context.Context, store.ID, [32]byte) (bool, error) {
		t.Error("key stored from a 1.0 stream")
		return true, nil
	}})
	for _, msg := range []*controlv1.AgentMessage{setKeyMessage(0x41), callMessage(p11PeerID)} {
		stream := h.subscribe(p11NodeID, 0)
		_ = stream.Send(msg)
		if got, err := stream.Recv(); err == nil {
			t.Fatalf("1.0 stream answered %v", got)
		}
	}
}

func TestTransport_DiscoRequestLimitsCloseStream(t *testing.T) {
	entered := make(chan struct{}, 8)
	h := newDiscoHarness(t, &stubDisco{setKey: func(context.Context, store.ID, [32]byte) (bool, error) {
		entered <- struct{}{}
		return true, nil
	}})
	t.Run("key registrations", func(t *testing.T) {
		stream := h.subscribe(p11NodeID, 1)
		for range discoKeysPerWindow {
			exchange(t, stream, setKeyMessage(0x41))
		}
		h.clock.Advance(discoRequestWindow + time.Second)
		exchange(t, stream, setKeyMessage(0x41))
		for range discoKeysPerWindow - 1 {
			exchange(t, stream, setKeyMessage(0x41))
		}
		_ = stream.Send(setKeyMessage(0x41))
		wantClosed(t, stream, codes.ResourceExhausted)
	})
	t.Run("hint requests", func(t *testing.T) {
		stream := h.subscribe(p11NodeID, 1)
		for range discoRequestsPerWindow {
			call(t, stream, p11PeerID)
		}
		_ = stream.Send(callMessage(p11PeerID))
		wantClosed(t, stream, codes.ResourceExhausted)
	})
	t.Run("one in flight", func(t *testing.T) {
		gate := &discoGate{now: h.clock.Now}
		if err := gate.admit(true); err != nil {
			t.Fatal(err)
		}
		if err := gate.admit(false); status.Code(err) != codes.ResourceExhausted {
			t.Fatalf("second request in flight = %v", err)
		}
		gate.release()
		if err := gate.admit(false); err != nil {
			t.Fatalf("request after the answer = %v", err)
		}
	})
}

// AB-12: every target gets the same empty answer, and only a mutually visible
// peer gets the hint, which names the authenticated sender.
func TestTransport_CallMeMaybeUniformAnswerAndDelivery(t *testing.T) {
	disco := &stubDisco{}
	h := newDiscoHarness(t, disco)
	a := h.subscribe(p11NodeID, 1)
	b := h.subscribe(p11PeerID, 1)

	call(t, a, p11PeerID) // not visible
	disco.setVisible(true)
	call(t, a, p11NodeID)  // itself
	call(t, a, p11RelayID) // visible but offline
	call(t, a, p11PeerID)

	got, err := b.Recv()
	if err != nil || got.GetCallMeMaybeHint().GetSourceNodeId() != p11NodeID {
		t.Fatalf("hint = %v, %v", got, err)
	}
	// B's next message is its own answer, so no other hint was queued before it.
	call(t, b, p11RelayID)
}

func TestTransport_CallMeMaybeIgnoresProtocol10Target(t *testing.T) {
	h := newDiscoHarness(t, &stubDisco{visible: true})
	b := h.subscribe(p11PeerID, 0)
	a := h.subscribe(p11NodeID, 1)
	call(t, a, p11PeerID)
	got := make(chan error, 1)
	go func() {
		msg, err := b.Recv()
		if err == nil && msg.GetCallMeMaybeHint() != nil {
			err = errors.New("hint on a 1.0 stream")
		} else {
			err = nil
		}
		got <- err
	}()
	select {
	case err := <-got:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(200 * time.Millisecond):
	}
}

func TestHintLimiter(t *testing.T) {
	clk := newFakeClock()
	l := newHintLimiter(clk.Now)
	source := store.ID{1}
	target := func(i int) store.ID { return store.ID{2, byte(i)} }
	for i := range hintPairBurst {
		if !l.allow(source, target(0)) {
			t.Fatalf("hint %d refused inside the burst", i)
		}
	}
	if l.allow(source, target(0)) {
		t.Fatal("pair burst exceeded")
	}
	for i := hintPairBurst; i < hintSenderPerWindow; i++ {
		if !l.allow(source, target(i)) {
			t.Fatalf("hint to another target refused at %d", i)
		}
	}
	if l.allow(source, target(99)) {
		t.Fatal("sender limit exceeded")
	}
	if !l.allow(store.ID{3}, target(0)) {
		t.Fatal("one sender used up the budget of another")
	}
	clk.Advance(hintSenderWindow + time.Second)
	if !l.allow(source, target(0)) {
		t.Fatal("limits did not recover")
	}
	if len(l.senders) != 1 || len(l.senders[source].pairs) != 1 {
		t.Fatalf("old entries kept: %d senders", len(l.senders))
	}
}

func TestDeliverHintDropsWhenFull(t *testing.T) {
	r := NewStreamRegistry(2, nil)
	hints := make(chan sideMessage, hintQueueSize)
	r.byNode[p11PeerID] = activeNodeStream{streamID: 7, hints: hints}
	r.acceptHints(p11PeerID, 6, nil) // an older stream must not detach the current one
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range hintQueueSize + 5 {
			r.deliverHint(p11PeerID, p11NodeID)
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("full hint queue blocked the sender")
	}
	if len(hints) != hintQueueSize {
		t.Fatalf("%d hints queued, want %d", len(hints), hintQueueSize)
	}
}
