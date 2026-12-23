package transport

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type stubPaths struct {
	mu    sync.Mutex
	nodes []string
}

func (p *stubPaths) saw(node store.ID) {
	p.mu.Lock()
	p.nodes = append(p.nodes, node.String())
	p.mu.Unlock()
}

func (p *stubPaths) SetHomeRelay(_, node store.ID, _ uint64, relayID string) bool {
	p.saw(node)
	return relayID == p11RelayID
}

func (p *stubPaths) PublishCandidates(_, node store.ID, _ uint64, c []*controlv1.PublishedCandidate) int {
	p.saw(node)
	return len(c)
}

func newPathsHarness(t *testing.T, paths PathService, streamer NetmapStreamer) *discoHarness {
	t.Helper()
	h := &discoHarness{t: t, ids: make(chan string, 4), clock: newFakeClock()}
	if streamer == nil {
		streamer = snapshotStreamer()
	}
	_, h.client, h.logs = startTestServer(t, ServerConfig{
		ChallengeHandler: &nodeHandler{ids: h.ids}, Now: h.clock.Now, Paths: paths, NetmapStreamer: streamer,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	h.ctx = ctx
	return h
}

func homeRelayMessage(relayID string) *controlv1.AgentMessage {
	return &controlv1.AgentMessage{Payload: &controlv1.AgentMessage_SetHomeRelay{
		SetHomeRelay: &controlv1.SetHomeRelayRequest{RelayId: relayID},
	}}
}

func candidatesMessage(addrs ...string) *controlv1.AgentMessage {
	req := &controlv1.PublishCandidatesRequest{}
	for _, a := range addrs {
		req.Candidates = append(req.Candidates, &controlv1.PublishedCandidate{AddrPort: a, Class: controlv1.CandidateClass_CANDIDATE_CLASS_REFLEXIVE})
	}
	return &controlv1.AgentMessage{Payload: &controlv1.AgentMessage_PublishCandidates{PublishCandidates: req}}
}

func TestTransport_PathMessagesAnswered(t *testing.T) {
	paths := &stubPaths{}
	h := newPathsHarness(t, paths, nil)
	stream := h.subscribe(p11NodeID, 1)
	for relay, want := range map[string]bool{p11RelayID: true, p11PeerID: false} {
		resp := exchange(t, stream, homeRelayMessage(relay)).GetSetHomeRelayResponse()
		if resp == nil || resp.GetAccepted() != want {
			t.Fatalf("home relay answer = %v, want accepted=%v", resp, want)
		}
	}
	resp := exchange(t, stream, candidatesMessage("203.0.113.7:41641", "203.0.113.8:41641")).GetPublishCandidatesResponse()
	if resp == nil || resp.GetAcceptedCount() != 2 {
		t.Fatalf("candidates answer = %v", resp)
	}
	paths.mu.Lock()
	defer paths.mu.Unlock()
	for _, node := range paths.nodes {
		if node != p11NodeID {
			t.Fatalf("stored for %s, want the authenticated node", node)
		}
	}
}

func TestTransport_PathsWithoutServiceRefusedQuietly(t *testing.T) {
	h := newPathsHarness(t, nil, nil)
	stream := h.subscribe(p11NodeID, 1)
	if resp := exchange(t, stream, homeRelayMessage(p11RelayID)).GetSetHomeRelayResponse(); resp == nil || resp.GetAccepted() {
		t.Fatalf("home relay answer = %v", resp)
	}
	if resp := exchange(t, stream, candidatesMessage("203.0.113.7:41641")).GetPublishCandidatesResponse(); resp == nil || resp.GetAcceptedCount() != 0 {
		t.Fatalf("candidates answer = %v", resp)
	}
}

func TestTransport_PathMessagesClosedOnProtocol10(t *testing.T) {
	paths := &stubPaths{}
	h := newPathsHarness(t, paths, nil)
	for _, msg := range []*controlv1.AgentMessage{homeRelayMessage(p11RelayID), candidatesMessage("203.0.113.7:41641")} {
		stream := h.subscribe(p11NodeID, 0)
		_ = stream.Send(msg)
		if got, err := stream.Recv(); err == nil {
			t.Fatalf("1.0 stream answered %v", got)
		}
	}
	if len(paths.nodes) != 0 {
		t.Fatal("paths stored from a 1.0 stream")
	}
}

// AB-05: a node that publishes too often loses its stream.
func TestAB05_PathRequestLimitsCloseStream(t *testing.T) {
	for name, tc := range map[string]struct {
		msg   *controlv1.AgentMessage
		limit int
	}{
		"home relay": {homeRelayMessage(p11RelayID), homeRelaysPerWindow},
		"candidates": {candidatesMessage("203.0.113.7:41641"), candidatesPerWindow},
	} {
		t.Run(name, func(t *testing.T) {
			h := newPathsHarness(t, &stubPaths{}, nil)
			stream := h.subscribe(p11NodeID, 1)
			for range tc.limit {
				exchange(t, stream, tc.msg)
			}
			h.clock.Advance(pathRequestWindow + time.Second)
			for range tc.limit {
				exchange(t, stream, tc.msg)
			}
			_ = stream.Send(tc.msg)
			wantClosed(t, stream, codes.ResourceExhausted)
		})
	}
}

func TestPathGate_OneInFlightPerKind(t *testing.T) {
	g := &pathGate{now: newFakeClock().Now}
	release, err := g.admit(homeRelayMessage(p11RelayID))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.admit(homeRelayMessage(p11RelayID)); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("second home relay in flight = %v", err)
	}
	if _, err := g.admit(candidatesMessage()); err != nil {
		t.Fatalf("the two kinds share a slot: %v", err)
	}
	release()
	if _, err := g.admit(homeRelayMessage(p11RelayID)); err != nil {
		t.Fatalf("home relay after the answer = %v", err)
	}
}

func TestTransport_PathMessageBeforeSnapshotClosesStream(t *testing.T) {
	paths := &stubPaths{}
	h := newPathsHarness(t, paths, &stubNetmapStreamer{fn: func(ctx context.Context, _ *AuthenticatedSession, _ *controlv1.SubscribeNetmapRequest, _ *SubscriberSender) error {
		<-ctx.Done()
		return nil
	}})
	h.ids <- p11NodeID
	stream, err := h.client.Connect(h.ctx)
	if err != nil {
		t.Fatal(err)
	}
	doHandshake(t, stream, 0, 1)
	for _, msg := range []*controlv1.AgentMessage{
		{Payload: &controlv1.AgentMessage_NetmapRequest{NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 1}}},
		homeRelayMessage(p11RelayID),
	} {
		if err := stream.Send(msg); err != nil {
			t.Fatal(err)
		}
	}
	wantClosed(t, stream, codes.FailedPrecondition)
	if len(paths.nodes) != 0 {
		t.Fatal("paths stored before the first snapshot")
	}
}
