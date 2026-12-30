package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/zed378/zedhub/internal/obs/metrics"
	"github.com/zed378/zedhub/internal/relay/certfile"
	"github.com/zed378/zedhub/internal/relay/config"
	"github.com/zed378/zedhub/internal/relay/feed"
	"github.com/zed378/zedhub/internal/relay/forward"
	"github.com/zed378/zedhub/internal/relay/identity"
	"github.com/zed378/zedhub/internal/relay/relaymetrics"
	"github.com/zed378/zedhub/internal/relay/stunserver"
	"github.com/zed378/zedhub/internal/relayproto"
	"github.com/zed378/zedhub/internal/relaytoken"
)

const (
	exitOK    = 0
	exitError = 1
	exitUsage = 2
)

var version = "dev" // set by scripts/build-all.sh (PG-64)

type relayIdentity interface {
	PublicKeyBase64() string
	Zero()
	Sign(relayproto.ChallengeTranscriptParams) ([relayproto.SignatureSize]byte, error)
}

type feedRunner interface {
	Run(ctx context.Context) error
}

type relayDeps struct {
	loadCfg      func(string) (*config.Config, error)
	loadIdentity func(string) (relayIdentity, error)
	openSTUN     func(*config.Config) (*stunserver.Server, error)
	loadCert     func(string, string) (tls.Certificate, error)
	openRelay    func(forward.Config) (relayServer, error)
	openFeed     func(feed.Config) (feedRunner, error)
	openMetrics  func(context.Context, netip.AddrPort, *metrics.Registry, func()) (metricsServer, error)
	reload       <-chan os.Signal
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := runWithAllDeps(ctx, argsOrEmpty(), os.Stdout, os.Stderr, defaultDeps())
	stop()
	os.Exit(code)
}

func defaultDeps() relayDeps {
	return relayDeps{
		loadCfg:      config.Load,
		loadIdentity: defaultLoadIdentity,
		openSTUN:     openSTUNServer,
		loadCert:     certfile.Load,
		openRelay:    func(c forward.Config) (relayServer, error) { return forward.Open(c) },
		openFeed:     func(c feed.Config) (feedRunner, error) { return feed.NewClient(c) },
		openMetrics:  defaultOpenMetrics,
	}
}

func defaultLoadIdentity(dir string) (relayIdentity, error) {
	id, err := identity.LoadOrCreate(dir)
	if err != nil {
		return nil, err
	}
	return &id, nil
}

func (deps relayDeps) startFeed(cfg *config.Config, id relayIdentity, events *stunserver.EventLogger, verifier *relaytoken.Verifier, relay relayServer) (feedRunner, error) {
	roots, err := cfg.Feed.RootCAs()
	if err != nil {
		return nil, err
	}
	var update func()
	if relay != nil {
		update = relay.OnStateUpdate
	}
	return deps.openFeed(feed.Config{
		RelayID:       cfg.Feed.RelayID,
		ControllerID:  cfg.Feed.ControllerID,
		ControllerURL: cfg.Feed.ControllerURL,
		RootCAs:       roots,
		Signer:        id,
		Verifier:      verifier,
		Codec:         relayproto.Codec{},
		OnClockSkew:   events.ClockSkew,
		OnFetchState:  events.FeedState,
		OnStateUpdate: update,
	})
}

func argsOrEmpty() []string {
	if len(os.Args) <= 1 {
		return nil
	}
	return os.Args[1:]
}

func openSTUNServer(cfg *config.Config) (*stunserver.Server, error) {
	return stunserver.Open(stunserver.Config{Addrs: cfg.STUNListen})
}

type singleStringFlag struct {
	value string
	set   bool
}

func (f *singleStringFlag) String() string { return f.value }

func (f *singleStringFlag) Set(v string) error {
	if f.set || v == "" {
		return errors.New("invalid flag value")
	}
	f.value = v
	f.set = true
	return nil
}

func run(args []string, stdout, stderr io.Writer) int {
	return runWithAllDeps(context.Background(), args, stdout, stderr, defaultDeps())
}

func runWithDeps(
	ctx context.Context,
	args []string,
	stdout, stderr io.Writer,
	loadCfg func(string) (*config.Config, error),
	openSrv func(*config.Config) (*stunserver.Server, error),
) int {
	deps := defaultDeps()
	deps.loadCfg = loadCfg
	deps.openSTUN = openSrv
	return runWithAllDeps(ctx, args, stdout, stderr, deps)
}

func runWithAllDeps(
	ctx context.Context,
	args []string,
	stdout, stderr io.Writer,
	deps relayDeps,
) int {
	if ctx == nil {
		ctx = context.Background()
	}
	flags := flag.NewFlagSet("zedhub-relay", flag.ContinueOnError)
	// AB-21: flag errors may contain credentials misplaced in names or values.
	flags.SetOutput(io.Discard)
	var cfgPath singleStringFlag
	flags.Var(&cfgPath, "config", "path to strict JSON relay configuration")
	printIdentity := flags.Bool("print-identity", false, "create identity if absent, print public key, and exit")
	showVersion := flags.Bool("version", false, "print version and exit")
	var help bool
	flags.BoolVar(&help, "help", false, "print help and exit")
	flags.BoolVar(&help, "h", false, "print help and exit")
	flags.Usage = func() {
		_, _ = fmt.Fprintln(flags.Output(), "Usage: zedhub-relay [--config path] [--print-identity] [--version] [--help]")
		_, _ = fmt.Fprintln(flags.Output(), "STUN is served when --config is given. The TCP/TLS relay listener starts only when the configuration names it.")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		_, _ = fmt.Fprintln(stderr, "zedhub-relay: invalid arguments")
		return exitUsage
	}
	if flags.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "zedhub-relay: unexpected positional arguments")
		return exitUsage
	}
	if *printIdentity && (*showVersion || !cfgPath.set) {
		_, _ = fmt.Fprintln(stderr, "zedhub-relay: invalid arguments")
		return exitUsage
	}
	if *showVersion && !help {
		line := "zedhub-relay " + version + "\n"
		if n, err := io.WriteString(stdout, line); err != nil || n != len(line) {
			return exitError
		}
		return exitOK
	}
	if help || !cfgPath.set {
		// P0-01, AB-21: render fixed help before writing so flag.PrintDefaults
		// cannot hide a destination failure or expose its error text.
		var usage bytes.Buffer
		flags.SetOutput(&usage)
		flags.Usage()
		if _, err := io.Copy(stdout, &usage); err != nil {
			return exitError
		}
		return exitOK
	}

	events := stunserver.NewEventLogger(stderr)
	cfg, err := deps.loadCfg(cfgPath.value)
	if err != nil {
		reason := "config"
		if errors.Is(err, config.ErrUnsupported) {
			reason = "unsupported"
		}
		events.Start(reason, true)
		return exitError
	}

	if *printIdentity {
		if cfg.IdentityDir == "" {
			events.Start("config", true)
			return exitError
		}
		id, err := deps.loadIdentity(cfg.IdentityDir)
		if err != nil {
			reason := "identity"
			if errors.Is(err, identity.ErrUnsupportedPlatform) {
				reason = "unsupported"
			}
			events.Start(reason, true)
			return exitError
		}
		defer id.Zero()
		line := id.PublicKeyBase64() + "\n"
		if n, err := io.WriteString(stdout, line); err != nil || n != len(line) {
			return exitError
		}
		return exitOK
	}

	if cfg.Relay != nil && cfg.Feed == nil {
		events.Start("config", true)
		return exitError
	}
	// Also without a certificate to reload: an unhandled SIGHUP ends the process,
	// so "systemctl reload" would stop a relay that serves STUN only.
	if deps.reload == nil {
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, syscall.SIGHUP)
		defer signal.Stop(ch)
		deps.reload = ch
	}
	var id relayIdentity
	if cfg.Feed != nil {
		id, err = deps.loadIdentity(cfg.IdentityDir)
		if err != nil {
			reason := "identity"
			if errors.Is(err, identity.ErrUnsupportedPlatform) {
				reason = "unsupported"
			}
			events.Start(reason, true)
			return exitError
		}
		defer id.Zero()
	}

	var cert tls.Certificate
	if cfg.Relay != nil {
		cert, err = deps.loadCert(cfg.Relay.TLSCertFile, cfg.Relay.TLSKeyFile)
		if err != nil {
			events.RelayListen(listenCertReason(err), true)
			return exitError
		}
	}
	srv, err := deps.openSTUN(cfg)
	if err != nil {
		events.Listen("listen", true)
		if cfg.Relay == nil {
			events.Start("listen", true)
		}
		return exitError
	}

	var relay relayServer
	defer func() { _ = srv.Close() }()
	var verifier *relaytoken.Verifier
	var fr feedRunner
	var expiry certificateExpiry
	if cfg.Feed != nil {
		verifier = relaytoken.NewVerifier()
		if cfg.Relay != nil {
			relay, err = deps.openRelay(forward.Config{
				Addrs: cfg.Relay.Listen, TLSCert: cert, RelayID: cfg.Feed.RelayID, Verifier: verifier,
			})
			if err != nil {
				reason := "listen"
				if errors.Is(err, forward.ErrInvalidCertificate) {
					reason = "tls"
				}
				events.RelayListen(reason, true)
				return exitError
			}
			defer func() { _ = relay.Close() }()
			expiry.store(cert)
		}
	}

	var ms metricsServer
	if cfg.MetricsListen != (netip.AddrPort{}) {
		sources := relaymetrics.Sources{STUN: srv.Stats}
		if verifier != nil {
			sources.StateFresh = verifier.StateFresh
		}
		if relay != nil {
			sources.Forward = relay.Stats
			sources.CertificateExpiry = expiry.get
		}
		r, refresh, err := relaymetrics.New(sources)
		if err != nil {
			events.Start("config", true)
			return exitError
		}
		open := deps.openMetrics
		if open == nil {
			open = defaultOpenMetrics
		}
		ms, err = open(ctx, cfg.MetricsListen, r, refresh)
		if err != nil {
			events.Listen("listen", true)
			return exitError
		}
		defer func() { _ = ms.Close() }()
	}

	if cfg.Feed != nil {
		fr, err = deps.startFeed(cfg, id, events, verifier, relay)
		if err != nil {
			events.Start("feed", true)
			return exitError
		}
	}

	events.Listen("none", false)
	if relay != nil {
		events.RelayListen("none", false)
	}
	events.Start("none", false)

	// ADR-221: close the metrics listener before canceling the relay workers.
	runCtx, cancelRun := context.WithCancel(context.WithoutCancel(ctx))
	stopWorkers := sync.OnceFunc(func() {
		if ms != nil {
			_ = ms.Close()
		}
		cancelRun()
	})
	defer stopWorkers()

	var wg sync.WaitGroup
	var stunErr, feedErr, relayErr error

	wg.Go(func() {
		select {
		case <-ctx.Done():
			stopWorkers()
		case <-runCtx.Done():
		}
	})
	if ms != nil {
		wg.Go(func() {
			if err := ms.Run(runCtx); err != nil && runCtx.Err() == nil {
				events.Listen("listen", true)
			}
		})
	}
	wg.Go(func() {
		defer stopWorkers()
		stunErr = srv.Run(runCtx)
	})

	if fr != nil {
		wg.Go(func() {
			defer stopWorkers()
			feedErr = fr.Run(runCtx)
		})
	}

	if relay != nil {
		wg.Go(func() {
			defer stopWorkers()
			relayErr = relay.Run(runCtx)
		})
		wg.Go(func() { deps.watchReload(runCtx, cfg.Relay, relay, events, &expiry) })
		wg.Go(func() { watchFreshness(runCtx, verifier, events) })
	}
	wg.Wait()

	var exitErr error
	switch {
	case stunErr != nil:
		exitErr = stunErr
	case relayErr != nil && !errors.Is(relayErr, runCtx.Err()):
		exitErr = relayErr
	// ADR-221: ordered shutdown maps a parent deadline to worker cancellation.
	case feedErr != nil && (ctx.Err() == nil || (!errors.Is(feedErr, ctx.Err()) && !errors.Is(feedErr, runCtx.Err()))):
		exitErr = feedErr
	}
	events.Shutdown(exitErr)
	if exitErr != nil {
		return exitError
	}
	return exitOK
}
