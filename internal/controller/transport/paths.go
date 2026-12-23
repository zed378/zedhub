package transport

import (
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// A stream that publishes more often is closed (AB-05). Both limits are initial
// values (ADR-183) and leave an honest agent room for clock and network jitter:
// it sends one home relay per 10 s with a burst of 3, and counts its candidate
// updates over 65 s.
const (
	homeRelaysPerWindow = 10
	candidatesPerWindow = 6
	pathRequestWindow   = time.Minute
)

// PathService keeps what the nodes publish about their paths, in memory only.
// Implementations must not log relay IDs, node IDs or addresses (AB-09, AB-21).
type PathService interface {
	// SetHomeRelay reports whether the relay is one the node may use. An empty
	// relayID clears the value.
	SetHomeRelay(networkID, nodeID store.ID, streamID uint64, relayID string) bool
	// PublishCandidates replaces the candidates and returns how many were kept.
	PublishCandidates(networkID, nodeID store.ID, streamID uint64, candidates []*controlv1.PublishedCandidate) int
}

type pathBudget struct {
	inFlight bool
	times    []time.Time
}

// pathGate allows one unanswered request of each kind per stream and bounds
// their rate.
type pathGate struct {
	mu         sync.Mutex
	now        func() time.Time
	homeRelay  pathBudget
	candidates pathBudget
}

func (g *pathGate) admit(msg *controlv1.AgentMessage) (release func(), err error) {
	budget, limit := &g.homeRelay, homeRelaysPerWindow
	if msg.GetPublishCandidates() != nil {
		budget, limit = &g.candidates, candidatesPerWindow
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	budget.times = recent(budget.times, now.Add(-pathRequestWindow))
	if budget.inFlight || len(budget.times) >= limit {
		return nil, status.Error(codes.ResourceExhausted, "control stream failed")
	}
	budget.times = append(budget.times, now)
	budget.inFlight = true
	return func() {
		g.mu.Lock()
		budget.inFlight = false
		g.mu.Unlock()
	}, nil
}

// answerPath handles one admitted path message. The answer says nothing about
// peers (AB-12).
func (s *controlService) answerPath(networkID, nodeID store.ID, streamID uint64, msg *controlv1.AgentMessage) *controlv1.ControllerMessage {
	if req := msg.GetSetHomeRelay(); req != nil {
		return &controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_SetHomeRelayResponse{
			SetHomeRelayResponse: &controlv1.SetHomeRelayResponse{
				Accepted: s.paths != nil && s.paths.SetHomeRelay(networkID, nodeID, streamID, req.GetRelayId()),
			},
		}}
	}
	kept := 0
	if s.paths != nil {
		kept = s.paths.PublishCandidates(networkID, nodeID, streamID, msg.GetPublishCandidates().GetCandidates())
	}
	return &controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_PublishCandidatesResponse{
		PublishCandidatesResponse: &controlv1.PublishCandidatesResponse{AcceptedCount: uint32(kept)}, // #nosec G115 -- at most MaxCandidatesPerPeer
	}}
}
