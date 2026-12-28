package transport

import (
	"context"
	"net/netip"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/subnet"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

// routesDeadline bounds the storage of one advertisement (initial value).
const routesDeadline = 5 * time.Second

// RouteService stores the prefixes that a subnet router offers (ADR-214).
type RouteService interface {
	// SetAdvertisedRoutes replaces the complete list of the node and returns how
	// many prefixes it holds now.
	SetAdvertisedRoutes(ctx context.Context, networkID, nodeID store.ID, prefixes []netip.Prefix) (int, error)
}

// answerRoutes stores an advertisement. A refusal answers with zero and must not
// end the stream: the node would lose its tunnel over an entry in its
// configuration.
func (s *controlService) answerRoutes(ctx context.Context, networkID, nodeID store.ID, req *controlv1.SetAdvertisedRoutesRequest) *controlv1.ControllerMessage {
	accepted := 0
	if prefixes, err := subnet.ParseList(req.GetPrefixes()); err == nil && s.routes != nil {
		ctx, cancel := context.WithTimeout(ctx, routesDeadline)
		defer cancel()
		if accepted, err = s.routes.SetAdvertisedRoutes(ctx, networkID, nodeID, prefixes); err != nil {
			accepted = 0
		}
	}
	return &controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_SetAdvertisedRoutesResponse{
		SetAdvertisedRoutesResponse: &controlv1.SetAdvertisedRoutesResponse{AcceptedCount: uint32(accepted)}, // #nosec G115 -- at most subnet.MaxPerNode.
	}}
}
