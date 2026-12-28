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

// RouteService stores what a subnet router or an exit node offers (ADR-214, ADR-216).
type RouteService interface {
	// SetAdvertisedRoutes replaces the complete list of the node and returns how
	// many prefixes it holds now.
	SetAdvertisedRoutes(ctx context.Context, networkID, nodeID store.ID, prefixes []netip.Prefix) (int, error)
	// SetExitOffer replaces the exit offer of the node.
	SetExitOffer(ctx context.Context, networkID, nodeID store.ID, ipv4, ipv6 bool) error
}

// answerExitOffer refuses like answerRoutes, without an end of the stream.
func (s *controlService) answerExitOffer(ctx context.Context, networkID, nodeID store.ID, req *controlv1.SetExitOfferRequest) *controlv1.ControllerMessage {
	accepted := false
	if s.routes != nil {
		ctx, cancel := context.WithTimeout(ctx, routesDeadline)
		defer cancel()
		accepted = s.routes.SetExitOffer(ctx, networkID, nodeID, req.GetIpv4(), req.GetIpv6()) == nil
	}
	return &controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_SetExitOfferResponse{
		SetExitOfferResponse: &controlv1.SetExitOfferResponse{Accepted: accepted},
	}}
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
