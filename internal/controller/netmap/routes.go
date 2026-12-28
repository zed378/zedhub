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
