package ipam

import (
	"context"
	"errors"

	"github.com/zed378/zedhub/internal/controller/store"
)

// MaxNetworks bounds the networks of one installation (initial value, ADR-141).
const MaxNetworks = 4096

// ErrNetworkLimit means that the installation holds MaxNetworks already.
var ErrNetworkLimit = errors.New("network limit exceeded")

// NetworkLister is the part of store.Repository that UsedULAPrefixes needs.
type NetworkLister interface {
	ListNetworks(ctx context.Context, req store.PageRequest) (*store.Page[store.Network], error)
}

// UsedULAPrefixes returns the IPv6 prefix of every network.
func UsedULAPrefixes(ctx context.Context, repo NetworkLister) ([]string, error) {
	var out []string
	req := store.PageRequest{Limit: store.MaxPageLimit}
	for {
		page, err := repo.ListNetworks(ctx, req)
		if err != nil {
			return nil, err
		}
		for _, n := range page.Items {
			if len(out) == MaxNetworks {
				return nil, ErrNetworkLimit
			}
			out = append(out, n.IPv6ULAPrefix)
		}
		if page.NextCursor == "" {
			return out, nil
		}
		req.Cursor = page.NextCursor
	}
}
