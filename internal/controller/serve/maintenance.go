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

func (p maintainedPublisher) pass(ctx context.Context) error {
	now := p.now().Unix()
	if _, err := p.repo.ExpireNodes(ctx, now, store.MaxMaintenanceBatchRows); err != nil {
		return err
	}
	if _, err := p.repo.MaintainJoinRequests(ctx, now, store.MaxMaintenanceBatchRows); err != nil {
		return err
	}
	if _, err := p.repo.PruneRemovedNodes(ctx, now, store.MaxMaintenanceBatchRows); err != nil {
		return err
	}
	if _, err := p.repo.PruneExpiredRelayRevocations(ctx, now, store.MaxMaintenanceBatchRows); err != nil {
		return err
	}
	if _, err := p.repo.PruneSessions(ctx, now, store.MaxMaintenanceBatchRows); err != nil {
		return err
	}
	_, err := p.repo.PruneReplays(ctx, now, store.MaxMaintenanceBatchRows)
	return err
}

func (p maintainedPublisher) Run(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() {
		err := p.controllerPublisher.Run(runCtx)
		// Cancel runCtx before returning so a pass blocked on storage stops at once.
		cancel()
		done <- err
	}()
	defer cancel()
	delay, retry, failing := netmap.DefaultPollInterval, maintenanceRetryMin, false
	for {
		if runCtx.Err() == nil {
			err := p.pass(runCtx)
			switch {
			case err == nil:
				if failing {
					p.events.Maintenance(nil)
				}
				delay, retry, failing = netmap.DefaultPollInterval, maintenanceRetryMin, false
			case runCtx.Err() != nil:
				// The stop or publisher exit interrupts the pass, and SQLite may
				// report that as a storage error. The next start runs the pass
				// again, and the exit path below returns the publisher's result.
			default:
				// ADR-153: late pruning is harmless, so a failed pass keeps the controller serving.
				p.events.Maintenance(err)
				delay, failing = retry, true
				retry = min(retry*2, maintenanceRetryMax)
			}
		}
		if runCtx.Err() != nil {
			err := <-done
			if ctx.Err() != nil {
				return errors.Join(ctx.Err(), err)
			}
			return err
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
