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

// auditPruneInterval is in seconds (initial value, ADR-210).
const auditPruneInterval = int64(60 * 60)

// maintainedPublisher shares the existing poll cadence and lifecycle owner.
type maintainedPublisher struct {
	controllerPublisher
	repo        store.Repository
	now         func() time.Time
	events      *EventLogger
	meter       *telemetry
	outboxFloor func() (int64, bool)
	// nextAudit is the Unix time of the next look for old audit events.
	nextAudit int64
	// nextOutbox is the Unix time of the next look for old outbox events.
	nextOutbox int64
}

func (p *maintainedPublisher) pass(ctx context.Context) error {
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
	if _, err := p.repo.PruneAPITokens(ctx, now, store.MaxMaintenanceBatchRows); err != nil {
		return err
	}
	if _, err := p.repo.PruneReplays(ctx, now, store.MaxMaintenanceBatchRows); err != nil {
		return err
	}
	if err := p.pruneAudit(ctx, now); err != nil {
		return err
	}
	return p.pruneOutbox(ctx, now)
}

// pruneAudit applies the retention of Q-10. A full batch means that more is
// waiting, so the next pass goes on at once.
func (p *maintainedPublisher) pruneAudit(ctx context.Context, now int64) error {
	// A clock before 1971 is wrong, and the cutoff below could wrap around.
	if now < store.AuditRetentionSeconds {
		return nil
	}
	// The second test covers a clock that went back.
	if now < p.nextAudit && p.nextAudit-now <= auditPruneInterval {
		return nil
	}
	n, err := p.repo.PruneAuditEvents(ctx, store.PruneAuditParams{
		CutoffUnix: now - store.AuditRetentionSeconds, Limit: store.MaxMaintenanceBatchRows,
		Audit: store.AuditInput{
			Actor: store.AuditActorRetention, Action: store.AuditActionAuditPrune, TargetType: "audit_events",
			Outcome: "success", OccurredAt: now,
		},
	})
	if err != nil {
		return err
	}
	if n < store.MaxMaintenanceBatchRows {
		p.nextAudit = now + auditPruneInterval
	}
	return nil
}

// pruneOutbox applies the 30-day retention of ADR-061 below the lowest position
// a live reader still needs. A full batch means that more is waiting, so the
// next pass goes on at once.
func (p *maintainedPublisher) pruneOutbox(ctx context.Context, now int64) error {
	// A clock before the retention window is wrong, and the cutoff below could wrap around.
	if now < store.DefaultOutboxRetentionSeconds {
		return nil
	}
	// The second test covers a clock that went back.
	if now < p.nextOutbox && p.nextOutbox-now <= auditPruneInterval {
		return nil
	}
	if p.outboxFloor == nil {
		return nil
	}
	floor, ok := p.outboxFloor()
	if !ok || floor < 0 {
		return nil
	}
	n, err := p.repo.PruneOutbox(ctx, store.PruneOutboxParams{
		CutoffUnix:          now - store.DefaultOutboxRetentionSeconds,
		Limit:               store.MaxMaintenanceBatchRows,
		HasActiveSequencers: true,
		MinActiveCommitPos:  &floor,
	})
	if err != nil {
		return err
	}
	if n < store.MaxMaintenanceBatchRows {
		p.nextOutbox = now + auditPruneInterval
	}
	return nil
}

func (p *maintainedPublisher) Run(ctx context.Context) error {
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
				p.meter.maintenance(runCtx, p.repo, nil)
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
				p.meter.maintenance(runCtx, p.repo, err)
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
