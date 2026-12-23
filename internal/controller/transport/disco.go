package transport

import (
	"context"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// All limits below are initial values (SG-03, P2-02 section 07).
const (
	// discoKeyDeadline bounds one key registration.
	discoKeyDeadline = 5 * time.Second
	// discoRequestsPerWindow closes a stream that sends more disco messages than
	// any agent needs. The hint limits below only drop hints silently.
	discoRequestsPerWindow = 30
	discoKeysPerWindow     = 4
	discoRequestWindow     = time.Minute

	hintPairInterval    = 5 * time.Second
	hintPairBurst       = 2
	hintSenderPerWindow = 10
	hintSenderWindow    = time.Minute
	// hintQueueSize bounds the hints that wait for one stream.
	hintQueueSize = 16
)

// DiscoService stores disco keys and decides who may wake whom (ADR-173, ADR-175).
// Implementations must not log keys or node IDs (AB-21).
type DiscoService interface {
	// SetDiscoKey registers the key once. It reports false when the node already
	// has another key or the key belongs to another node.
	SetDiscoKey(ctx context.Context, networkID, nodeID store.ID, key [controlproto.DiscoPublicKeySize]byte) (bool, error)
	// MutuallyVisible reports whether both nodes see each other in the netmap
	// that was last sent to them.
	MutuallyVisible(networkID, a, b store.ID) bool
}

// sideMessage is a message outside the netmap queue. taken runs before the send,
// so a client that answers at once never meets its own old request.
type sideMessage struct {
	msg   *controlv1.ControllerMessage
	taken func()
}

// hintLimiter limits call-me-maybe per sender and per pair. It lives as long as
// the server, so a reconnect gives no new budget (AB-07).
type hintLimiter struct {
	mu      sync.Mutex
	now     func() time.Time
	senders map[store.ID]*hintSender
}

type hintSender struct {
	sent  []time.Time
	pairs map[store.ID][]time.Time
}

func newHintLimiter(now func() time.Time) *hintLimiter {
	if now == nil {
		now = time.Now
	}
	return &hintLimiter{now: now, senders: make(map[store.ID]*hintSender)}
}

func recent(times []time.Time, cutoff time.Time) []time.Time {
	keep := times[:0]
	for _, t := range times {
		if t.After(cutoff) {
			keep = append(keep, t)
		}
	}
	return keep
}

// allow is called for authorized pairs only, which bounds both maps by the
// number of nodes and by the hints per window.
func (l *hintLimiter) allow(source, target store.ID) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	for id, s := range l.senders {
		if s.sent = recent(s.sent, now.Add(-hintSenderWindow)); len(s.sent) == 0 {
			delete(l.senders, id)
		}
	}
	s := l.senders[source]
	if s == nil {
		s = &hintSender{pairs: make(map[store.ID][]time.Time)}
	}
	pairWindow := hintPairInterval * hintPairBurst
	for id, times := range s.pairs {
		if times = recent(times, now.Add(-pairWindow)); len(times) == 0 {
			delete(s.pairs, id)
		} else {
			s.pairs[id] = times
		}
	}
	if len(s.sent) >= hintSenderPerWindow || len(s.pairs[target]) >= hintPairBurst {
		return false
	}
	s.sent = append(s.sent, now)
	s.pairs[target] = append(s.pairs[target], now)
	l.senders[source] = s
	return true
}

// discoGate allows one unanswered disco message per stream and bounds their rate.
type discoGate struct {
	mu       sync.Mutex
	now      func() time.Time
	inFlight bool
	times    []time.Time
	keys     []time.Time
}

func (g *discoGate) admit(isKey bool) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	g.times = recent(g.times, now.Add(-discoRequestWindow))
	g.keys = recent(g.keys, now.Add(-discoRequestWindow))
	if g.inFlight || len(g.times) >= discoRequestsPerWindow || (isKey && len(g.keys) >= discoKeysPerWindow) {
		return status.Error(codes.ResourceExhausted, "control stream failed")
	}
	g.times = append(g.times, now)
	if isKey {
		g.keys = append(g.keys, now)
	}
	g.inFlight = true
	return nil
}

func (g *discoGate) release() {
	g.mu.Lock()
	g.inFlight = false
	g.mu.Unlock()
}

// answerDisco handles one admitted disco message. It returns nil for any other message.
func (s *controlService) answerDisco(ctx context.Context, networkID, nodeID store.ID, msg *controlv1.AgentMessage) *controlv1.ControllerMessage {
	switch p := msg.GetPayload().(type) {
	case *controlv1.AgentMessage_SetDiscoKey:
		accepted := false
		if s.disco != nil {
			var key [controlproto.DiscoPublicKeySize]byte
			copy(key[:], p.SetDiscoKey.GetDiscoPublicKey())
			setCtx, cancel := context.WithTimeout(ctx, discoKeyDeadline)
			ok, err := s.disco.SetDiscoKey(setCtx, networkID, nodeID, key)
			cancel()
			accepted = ok && err == nil
		}
		// A refusal must not end the stream: the node would lose its netmap and
		// its tunnel over a key that only path discovery needs.
		return &controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_SetDiscoKeyResponse{
			SetDiscoKeyResponse: &controlv1.SetDiscoKeyResponse{Accepted: accepted},
		}}
	case *controlv1.AgentMessage_CallMeMaybeRequest:
		target, err := store.ParseID(p.CallMeMaybeRequest.GetTargetNodeId())
		if err == nil && s.disco != nil && target != nodeID &&
			s.disco.MutuallyVisible(networkID, nodeID, target) && s.hints.allow(nodeID, target) {
			s.registry.deliverHint(target.String(), nodeID.String())
		}
		// AB-12: the answer never tells whether the target exists, is online or got the hint.
		return &controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_CallMeMaybeResponse{
			CallMeMaybeResponse: &controlv1.CallMeMaybeResponse{},
		}}
	}
	return nil
}

// acceptHints lets the stream receive hints. Streams on 1.0 never call it.
func (r *StreamRegistry) acceptHints(nodeID string, streamID uint64, hints chan sideMessage) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if entry, ok := r.byNode[nodeID]; ok && entry.streamID == streamID {
		entry.hints = hints
		r.byNode[nodeID] = entry
	}
}

// deliverHint never blocks: a hint that finds no stream or no room is lost, and
// the sender keeps probing on its own schedule.
func (r *StreamRegistry) deliverHint(target, source string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry := r.byNode[target]
	if entry.hints == nil {
		return
	}
	select {
	case entry.hints <- sideMessage{msg: &controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_CallMeMaybeHint{
		CallMeMaybeHint: &controlv1.CallMeMaybeHint{SourceNodeId: source},
	}}}:
	default:
	}
}
