package admin

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
)

type controllerServer interface {
	Serve(context.Context, net.Listener) error
	Shutdown(context.Context) error
}

type controllerPublisher interface {
	Run(context.Context) error
}

// runController owns both workers. ADR-103 makes recoverable outbox failures
// hub-local, so API/enrollment remain available; an actual worker exit still
// ends serving and joins both workers (P1-06/P1-08).
func runController(ctx context.Context, srv controllerServer, publisher controllerPublisher, ln net.Listener) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	serverDone := make(chan error, 1)
	publisherDone := make(chan error, 1)
	go func() { serverDone <- srv.Serve(runCtx, ln) }()
	go func() { publisherDone <- publisher.Run(runCtx) }()

	var serverErr, publisherErr error
	select {
	case <-ctx.Done():
	case serverErr = <-serverDone:
		serverDone = nil
	case publisherErr = <-publisherDone:
		publisherDone = nil
	}
	// P1-06/P1-08: an early publisher exit is expected only if the parent
	// stopped it; our later teardown must not hide an independent failure.
	publisherStopErr := ctx.Err()
	cancel()
	shutdownErr := shutdownController(srv)
	if serverDone != nil {
		serverErr = <-serverDone
	}
	if publisherDone != nil {
		publisherErr = <-publisherDone
		publisherStopErr = runCtx.Err()
	}

	// AB-21: dependency errors can contain credentials or raw netmap data.
	// Preserve bounded operation categories and classification, never raw text.
	var failures []error
	if serverErr != nil {
		failures = append(failures, fmt.Errorf("controller HTTPS serve: %w", store.ErrStorage))
	}
	if publisherErr != nil && !onlyPublisherStop(publisherErr, publisherStopErr) {
		failures = append(failures, fmt.Errorf("controller netmap publisher: %w", store.ErrStorage))
	}
	return errors.Join(append(failures, shutdownErr)...)
}

// P1-06/P1-08, AB-21: errors.Is matches any joined cause; an independent
// failure must survive teardown even when another cause is cancellation.
func onlyPublisherStop(err, stop error) bool {
	if stop == nil {
		return false
	}
	switch wrapped := err.(type) {
	case interface{ Unwrap() []error }:
		causes := wrapped.Unwrap()
		if len(causes) == 0 {
			return false
		}
		for _, cause := range causes {
			if !onlyPublisherStop(cause, stop) {
				return false
			}
		}
		return true
	case interface{ Unwrap() error }:
		return onlyPublisherStop(wrapped.Unwrap(), stop)
	default:
		return err == stop
	}
}

func shutdownController(srv controllerServer) error {
	// ADR-121/PG-36: five seconds is the accepted initial shutdown value.
	// The parent may already be canceled, so cleanup needs a fresh context.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		return fmt.Errorf("controller HTTPS shutdown: %w", store.ErrStorage)
	}
	return nil
}
