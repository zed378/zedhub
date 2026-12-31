package serve

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/zed378/zedhub/internal/controller/challenge"
	"github.com/zed378/zedhub/internal/controller/console"
	"github.com/zed378/zedhub/internal/controller/httpapi"
	"github.com/zed378/zedhub/internal/controller/ipam"
	"github.com/zed378/zedhub/internal/controller/netmap"
	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/relayfeed"
	"github.com/zed378/zedhub/internal/controller/relayissue"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/obs/metrics"
)

const (
	defaultListenAddr        = "127.0.0.1:8443"
	defaultShutdownTimeout   = 5 * time.Second // ADR-121, PG-36: initial value.
	defaultWorkerJoinTimeout = 5 * time.Second // PG-49(d): initial value.
)

// Config holds the host-validated runtime dependencies for zedhub-controller serve.
type Config struct {
	ControllerID           string
	Repo                   store.Repository
	Pepper                 pepper.Secret
	Certificates           []tls.Certificate
	ListenAddr             string
	OriginMTLS             bool
	OriginClientCAs        *x509.CertPool
	AllowedTunnelCIDRs     []netip.Prefix
	MandatoryTunnelPath    bool
	CloudflareOverwritesIP bool
	SourceAttribution      transport.SourceAttributionMode
	Now                    func() time.Time
	MonoNow                func() time.Time
	AllocateIPs            store.IPAllocator
	RESTHandler            http.Handler
	// Accounts turns on the management API. When nil, every /api/v1 request is refused.
	Accounts *AccountsConfig
	// RelayKeys enables relay token issuance. When nil, every token request gets
	// empty results and no relay admits anyone (P2-04 section 14.1).
	RelayKeys relayissue.KeyLoader
	// MetricsListen serves the metrics on loopback. The zero value turns it off.
	MetricsListen netip.AddrPort
	// DataDir is the folder of the database, for the free space of its disk.
	DataDir string
	Stdout  io.Writer
	Stderr  io.Writer
	Events  *EventLogger
}

// Run starts the controller challenge handler, durable netmap hub, and TLS 1.3
// HTTP/2 listener with AB-21 sanitized lifecycle and challenge event logging.
func Run(ctx context.Context, cfg Config) error {
	events := cfg.Events
	if events == nil {
		events = NewEventLogger(cfg.Stderr)
	}
	if cfg.Repo == nil {
		err := fmt.Errorf("%w: controller repository required", store.ErrInvalidInput)
		events.Start(err)
		return err
	}
	if err := ValidateControllerIdentity(cfg.ControllerID); err != nil {
		wrapped := fmt.Errorf("%w: invalid controller identity", store.ErrInvalidInput)
		events.Start(wrapped)
		return wrapped
	}
	if len(cfg.Certificates) == 0 {
		err := fmt.Errorf("%w: tls-cert and tls-key are required (plaintext HTTP fallback is forbidden)", store.ErrInvalidInput)
		events.Start(err)
		return err
	}
	if _, ok := cfg.Pepper.Bytes(); !ok {
		err := fmt.Errorf("%w: pepper secret required", store.ErrInvalidInput)
		events.Start(err)
		return err
	}

	now := cfg.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	monoNow := cfg.MonoNow
	if monoNow == nil {
		monoNow = time.Now
	}
	var disk func() (free, size uint64, ok bool)
	if cfg.DataDir != "" {
		disk = diskUsage(cfg.DataDir)
	}
	meter, err := newTelemetry(now, disk)
	if err != nil {
		wrapped := fmt.Errorf("%w: build metrics", store.ErrInvalidInput)
		events.Start(wrapped)
		return wrapped
	}
	events.meter = meter
	alloc := cfg.AllocateIPs
	if alloc == nil {
		alloc = ipam.AllocateLowestFree
	}
	adm := transport.NewAdmissionController(nil)
	reg := transport.NewStreamRegistry(controlproto.MaxControllerStreams, adm)
	restHandler := cfg.RESTHandler
	if restHandler == nil {
		restHandler = httpapi.NewHandler()
	}
	var consoleHandler http.Handler
	if cfg.Accounts != nil {
		page, err := console.New(console.Files())
		// A broken console must not stop the control service (ADR-215).
		events.Console(err)
		consoleHandler = page
		api, err := newManagementAPI(cfg, events, presence{reg, meter}, now)
		if err != nil {
			events.Start(err)
			return err
		}
		restHandler = api
	}
	listenAddr := cfg.ListenAddr
	if listenAddr == "" {
		listenAddr = defaultListenAddr
	}
	// ADR-084/121, AB-10: reject inconsistent direct-origin settings before
	// reserving history; private-CA chaining cannot authorize source headers.
	if (cfg.SourceAttribution != transport.SourceAttributionNone && cfg.SourceAttribution != transport.SourceAttributionDirectTCP) ||
		(!cfg.OriginMTLS && (cfg.MandatoryTunnelPath || cfg.CloudflareOverwritesIP || cfg.OriginClientCAs != nil || len(cfg.AllowedTunnelCIDRs) > 0)) {
		err := fmt.Errorf("%w: invalid origin configuration", store.ErrInvalidInput)
		events.Start(err)
		return err
	}
	if cfg.OriginMTLS {
		// ADR-049/121, AB-10: callers may bypass CLI validation. Refuse an
		// unrestricted origin before reserving history or opening a listener.
		addr, addrErr := netip.ParseAddrPort(listenAddr)
		valid := addrErr == nil && !addr.Addr().IsUnspecified() &&
			(addr.Addr().IsLoopback() || addr.Addr().IsPrivate()) &&
			cfg.OriginClientCAs != nil && len(cfg.AllowedTunnelCIDRs) > 0 &&
			cfg.MandatoryTunnelPath && !cfg.CloudflareOverwritesIP &&
			cfg.SourceAttribution == transport.SourceAttributionNone
		for _, prefix := range cfg.AllowedTunnelCIDRs {
			valid = valid && prefix.IsValid() && prefix.Bits() > 0
		}
		if !valid {
			err := fmt.Errorf("%w: invalid origin configuration", store.ErrInvalidInput)
			events.Start(err)
			return err
		}
	}

	loginOrigin := ""
	if cfg.Accounts != nil {
		origin, err := httpapi.ParseOrigin(cfg.Accounts.PublicOrigin)
		if err != nil {
			events.Start(err)
			return err
		}
		loginOrigin = origin
	}
	challengeHandler, err := challenge.NewHandler(challenge.HandlerConfig{
		ControllerID: cfg.ControllerID,
		Repo:         cfg.Repo,
		Pepper:       cfg.Pepper,
		MonoNow:      monoNow,
		WallNow:      now,
		AllocateIPs:  alloc,
		LoginOrigin:  loginOrigin,
	})
	if err != nil {
		wrapped := fmt.Errorf("%w: build controller challenge handler", store.ErrInvalidInput)
		events.Start(wrapped)
		return wrapped
	}

	feedHandler, err := relayfeed.NewHandler(relayfeed.Config{
		ControllerID: cfg.ControllerID,
		Store:        cfg.Repo,
		SourceIP:     transport.TrustedSourceIP,
		Observer:     &relayFeedObserver{events: events, now: now},
		OnFetched:    meter.relayFetched,
		Now:          now,
	})
	if err != nil {
		wrapped := fmt.Errorf("%w: build relay state feed", store.ErrInvalidInput)
		events.Start(wrapped)
		return wrapped
	}
	var tokenIssuer transport.RelayTokenIssuer
	if cfg.RelayKeys != nil {
		issuer, err := newRelayTokenIssuer(ctx, cfg, now)
		if err != nil {
			events.Start(err)
			return err
		}
		defer issuer.Close()
		tokenIssuer = issuer
	}

	hub, err := NewNetmapHub(ctx, netmap.HubConfig{
		Repo:     cfg.Repo,
		Registry: reg,
		Now:      now,
		OnPoll:   meter.netmapPoll,
	})
	events.HistoryEpoch(err)
	if err != nil {
		wrapped := fmt.Errorf("build controller netmap hub: %w", store.ErrStorage)
		events.Start(wrapped)
		return wrapped
	}

	srv, err := transport.NewServer(transport.ServerConfig{
		Certificates:           cfg.Certificates,
		OriginMTLS:             cfg.OriginMTLS,
		OriginClientCAs:        cfg.OriginClientCAs,
		AllowedTunnelCIDRs:     cfg.AllowedTunnelCIDRs,
		MandatoryTunnelPath:    cfg.MandatoryTunnelPath,
		CloudflareOverwritesIP: cfg.CloudflareOverwritesIP,
		SourceAttribution:      cfg.SourceAttribution,
		Admission:              adm,
		Registry:               reg,
		ChallengeHandler:       events.ObserveChallenge(challengeHandler),
		NetmapStreamer:         hub,
		RelayTokenIssuer:       tokenIssuer,
		Disco:                  hub,
		Routes:                 hub,
		Paths:                  hub,
		RelayFeed:              feedHandler,
		RESTHandler:            restHandler,
		ConsoleHandler:         consoleHandler,
		HealthCheck:            cfg.Repo.Ping,
		ErrorLogWriter:         events.destination,
	})
	if err != nil {
		wrapped := fmt.Errorf("build controller transport: %w", store.ErrInvalidInput)
		events.Start(wrapped)
		return wrapped
	}

	ln, err := net.Listen("tcp", listenAddr)
	events.Listen(err)
	if err != nil {
		wrapped := errors.Join(fmt.Errorf("listen TLS: %w", store.ErrStorage), shutdownServer(srv))
		events.Start(wrapped)
		return wrapped
	}
	defer func() { _ = ln.Close() }()
	stopMetrics, err := serveMetrics(ctx, cfg.MetricsListen, meter, adm, events)
	if err != nil {
		wrapped := errors.Join(fmt.Errorf("listen metrics: %w", store.ErrStorage), shutdownServer(srv))
		events.Start(wrapped)
		return wrapped
	}
	defer stopMetrics()

	if cfg.Stdout != nil {
		_, _ = fmt.Fprintln(cfg.Stdout, "zedhub-controller listening on configured address (TLS 1.3)")
	}
	events.Start(nil)

	runErr := runLifecycle(ctx, srv, &maintainedPublisher{controllerPublisher: hub, repo: cfg.Repo, now: now, events: events, meter: meter, outboxFloor: hub.OutboxFloor}, ln)
	events.Shutdown(runErr)
	return runErr
}

// serveMetrics starts the loopback listener, if there is one. A later failure is
// logged, because the control service does not depend on it.
func serveMetrics(ctx context.Context, addr netip.AddrPort, meter *telemetry, adm *transport.AdmissionController, events *EventLogger) (stop func(), err error) {
	if !addr.IsValid() {
		return func() {}, nil
	}
	process, err := metrics.RegisterProcess(meter.reg)
	if err != nil {
		return nil, err
	}
	srv, err := metrics.Listen(ctx, addr, meter.reg, func() {
		process()
		meter.copyAdmission(adm.Snapshot())
	})
	if err != nil {
		return nil, err
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := srv.Run(runCtx); err != nil {
			events.emit("metrics", "failure", true)
		}
	}()
	return func() { cancel(); <-done }, nil
}

// newRelayTokenIssuer fails closed when a signing key that is in use, or soon
// will be, cannot be loaded (P2-04 section 14.1).
func newRelayTokenIssuer(ctx context.Context, cfg Config, now func() time.Time) (*relayissue.Issuer, error) {
	issuer, err := relayissue.New(relayissue.Config{
		Store:        cfg.Repo,
		Keys:         cfg.RelayKeys,
		ControllerID: cfg.ControllerID,
		Now:          now,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: build relay token issuer", store.ErrInvalidInput)
	}
	if err := issuer.CheckKeys(ctx); err != nil {
		issuer.Close()
		return nil, fmt.Errorf("%w: relay signing key unavailable", store.ErrInvalidInput)
	}
	return issuer, nil
}

type controllerServer interface {
	Serve(context.Context, net.Listener) error
	Shutdown(context.Context) error
}

type controllerPublisher interface {
	Run(context.Context) error
}

func runLifecycle(ctx context.Context, srv controllerServer, publisher controllerPublisher, ln net.Listener) error {
	return runLifecycleWithJoinTimeout(ctx, srv, publisher, ln, defaultWorkerJoinTimeout)
}

func runLifecycleWithJoinTimeout(ctx context.Context, srv controllerServer, publisher controllerPublisher, ln net.Listener, joinTimeout time.Duration) error {
	if joinTimeout <= 0 {
		joinTimeout = defaultWorkerJoinTimeout
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	serverDone := make(chan error, 1)
	publisherDone := make(chan error, 1)
	// Keep serverDone and publisherDone immutable so late worker sends never
	// race with or block on nil channels after a join timeout (PG-49(d)).
	go func(ch chan<- error) { ch <- srv.Serve(runCtx, ln) }(serverDone)
	go func(ch chan<- error) { ch <- publisher.Run(runCtx) }(publisherDone)

	waitServer := serverDone
	waitPublisher := publisherDone
	var serverErr, publisherErr error
	select {
	case <-ctx.Done():
	case serverErr = <-waitServer:
		waitServer = nil
	case publisherErr = <-waitPublisher:
		waitPublisher = nil
	}
	// P1-06/P1-08: classify an early publisher exit before our teardown or a
	// later parent cancellation can hide an independent worker failure.
	publisherStopErr := ctx.Err()
	cancel()
	shutdownErr := shutdownServer(srv)

	// PG-49(d): bound the remaining joins with one shared timer started after
	// shutdownServer returns. Both channels stay buffered so a late worker can
	// finish without blocking on its send.
	var serverTimedOut, publisherTimedOut bool
	if waitServer != nil || waitPublisher != nil {
		timer := time.NewTimer(joinTimeout)
		defer timer.Stop()
		for waitServer != nil || waitPublisher != nil {
			select {
			case serverErr = <-waitServer:
				waitServer = nil
			case publisherErr = <-waitPublisher:
				waitPublisher = nil
				publisherStopErr = runCtx.Err()
			case <-timer.C:
				serverTimedOut = waitServer != nil
				publisherTimedOut = waitPublisher != nil
				waitServer = nil
				waitPublisher = nil
			}
		}
	}

	// AB-21: dependency errors can contain credentials or raw netmap data.
	// Preserve bounded operation categories and classification, never raw text.
	var failures []error
	if serverTimedOut {
		failures = append(failures, fmt.Errorf("controller HTTPS serve did not stop: %w", store.ErrStorage))
	} else if serverErr != nil {
		failures = append(failures, fmt.Errorf("controller HTTPS serve: %w", store.ErrStorage))
	}
	if publisherTimedOut {
		failures = append(failures, fmt.Errorf("controller netmap publisher did not stop: %w", store.ErrStorage))
	} else if publisherErr != nil && !onlyPublisherStop(publisherErr, publisherStopErr) {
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

func shutdownServer(srv controllerServer) error {
	ctx, cancel := context.WithTimeout(context.Background(), defaultShutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		return fmt.Errorf("controller HTTPS shutdown: %w", store.ErrStorage)
	}
	return nil
}
