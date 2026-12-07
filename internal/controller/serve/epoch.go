package serve

import (
	"context"
	"fmt"

	"github.com/zed378/zedhub/internal/controller/netmap"
	"github.com/zed378/zedhub/internal/controller/store"
)

// NewNetmapHub reserves the durable ADR-114 base once, before the controller
// opens its listener. Failure never falls back to a random or reused history.
func NewNetmapHub(ctx context.Context, cfg netmap.HubConfig) (*netmap.Hub, error) {
	if cfg.Repo == nil {
		return nil, fmt.Errorf("reserve controller history epoch: %w", store.ErrStorage)
	}
	base, err := cfg.Repo.NextHistoryEpoch(ctx)
	if err != nil {
		// AB-21: do not expose backend diagnostics through startup errors.
		return nil, fmt.Errorf("reserve controller history epoch: %w", store.ErrStorage)
	}
	cfg.HistoryEpoch = base
	hub, err := netmap.NewHubContext(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("build controller netmap hub: %w", store.ErrStorage)
	}
	return hub, nil
}
