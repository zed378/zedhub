package serve

import (
	"context"
	"errors"
	"time"

	"github.com/zed378/zedhub/internal/controller/netmap"
	"github.com/zed378/zedhub/internal/controller/store"
)

// ADR-153: retry bounds match the ADR-103 outbox poll (initial values).
const (
	maintenanceRetryMin = time.Second
	maintenanceRetryMax = 30 * time.Second
)

// maintainedPublisher shares the existing poll cadence and lifecycle owner.
// ADR-142 maintenance never invokes audit or outbox retention.
type maintainedPublisher struct {
	controllerPublisher
	repo   store.Repository
	now    func() time.Time
	events *EventLogger
}

func (p maintainedPublisher) Run(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- p.controllerPublisher.Run(runCtx) }()
	defer cancel()
	delay, retry, failing := netmap.DefaultPollInterval, maintenanceRetryMin, false
	for {
		if ctx.Err() == nil {
			_, err := p.repo.PruneRemovedNodes(runCtx, p.now().Unix(), store.MaxMaintenanceBatchRows)
			switch {
			case err == nil:
				if failing {
					p.events.Maintenance(nil)
				}
				delay, retry, failing = netmap.DefaultPollInterval, maintenanceRetryMin, false
			case ctx.Err() != nil:
				// The stop interrupts the pass, and SQLite may report that as a
				// storage error. The next start runs the pass again, and the
				// select below returns the stop.
			default:
				// ADR-153: late pruning is harmless, so a failed pass keeps the controller serving.
				p.events.Maintenance(err)
				delay, failing = retry, true
				retry = min(retry*2, maintenanceRetryMax)
			}
		}
		timer := time.NewTimer(delay)
		select {
		case err := <-done:
			timer.Stop()
			return err
		case <-ctx.Done():
			timer.Stop()
			cancel()
			return errors.Join(ctx.Err(), <-done)
		case <-timer.C:
		}
	}
}
