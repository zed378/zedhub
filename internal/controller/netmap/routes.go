package netmap

import (
	"context"
	"net/netip"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/transport"
)

var _ transport.RouteService = (*Hub)(nil)

// SetAdvertisedRoutes stores what an authenticated node offers. Nothing of it
// reaches a netmap before an administrator approves it (AB-18).
func (h *Hub) SetAdvertisedRoutes(ctx context.Context, networkID, nodeID store.ID, prefixes []netip.Prefix) (int, error) {
	return h.repo.SetAdvertisedRoutes(ctx, networkID, nodeID, prefixes, h.now().UTC().Unix())
}

// SetExitOffer stores the offer of an authenticated node to be an exit (AB-19).
func (h *Hub) SetExitOffer(ctx context.Context, networkID, nodeID store.ID, ipv4, ipv6 bool) error {
	return h.repo.SetExitOffer(ctx, networkID, nodeID, ipv4, ipv6, h.now().UTC().Unix())
}
