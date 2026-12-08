package serve

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/zed378/zedhub/internal/controller/netmap"
	"github.com/zed378/zedhub/internal/controller/store"
)

// maintainedPublisher shares the existing poll cadence and lifecycle owner.
// ADR-142 maintenance never invokes audit or outbox retention.
type maintainedPublisher struct {
	controllerPublisher
	repo store.Repository
	now  func() time.Time
}

func (p maintainedPublisher) Run(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- p.controllerPublisher.Run(runCtx) }()
	defer cancel()
	ticker := time.NewTicker(netmap.DefaultPollInterval)
	defer ticker.Stop()
	for {
		if ctx.Err() == nil {
			if _, err := p.repo.PruneRemovedNodes(runCtx, p.now().Unix(), store.MaxMaintenanceBatchRows); err != nil {
				stopErr := ctx.Err()
				cancel()
				publisherErr := <-done
				if onlyPublisherStop(err, stopErr) && onlyPublisherStop(publisherErr, runCtx.Err()) {
					return stopErr
				}
				return fmt.Errorf("controller tombstone maintenance: %w", store.ErrStorage)
			}
		}
		select {
		case err := <-done:
			return err
		case <-ctx.Done():
			cancel()
			return errors.Join(ctx.Err(), <-done)
		case <-ticker.C:
		}
	}
}
