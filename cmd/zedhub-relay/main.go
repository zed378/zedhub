package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/zed378/zedhub/internal/relay/config"
	"github.com/zed378/zedhub/internal/relay/feed"
	"github.com/zed378/zedhub/internal/relay/identity"
	"github.com/zed378/zedhub/internal/relay/stunserver"
	"github.com/zed378/zedhub/internal/relayproto"
	"github.com/zed378/zedhub/internal/relaytoken"
)

const (
	exitOK    = 0
	exitError = 1
	exitUsage = 2
)

var version = "dev"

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
	openFeed     func(*config.Config, relayIdentity, *stunserver.EventLogger) (feedRunner, error)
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
		openFeed:     defaultOpenFeed,
	}
}

func defaultLoadIdentity(dir string) (relayIdentity, error) {
	id, err := identity.LoadOrCreate(dir)
	if err != nil {
		return nil, err
	}
	return &id, nil
}

func defaultOpenFeed(cfg *config.Config, id relayIdentity, events *stunserver.EventLogger) (feedRunner, error) {
	roots, err := cfg.Feed.RootCAs()
	if err != nil {
		return nil, err
	}
	verifier := relaytoken.NewVerifier()
	return feed.NewClient(feed.Config{
		RelayID:       cfg.Feed.RelayID,
		ControllerID:  cfg.Feed.ControllerID,
		ControllerURL: cfg.Feed.ControllerURL,
		RootCAs:       roots,
		Signer:        id,
		Verifier:      verifier,
		Codec:         relayproto.Codec{},
		OnClockSkew:   events.ClockSkew,
		OnFetchState:  events.FeedState,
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
		_, _ = fmt.Fprintln(flags.Output(), "STUN is served when --config is given; relay forwarding is not implemented.")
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

	srv, err := deps.openSTUN(cfg)
	if err != nil {
		events.Listen("listen", true)
		events.Start("listen", true)
		return exitError
	}

	var fr feedRunner
	if cfg.Feed != nil {
		fr, err = deps.openFeed(cfg, id, events)
		if err != nil {
			_ = srv.Close()
			events.Start("feed", true)
			return exitError
		}
	}

	events.Listen("none", false)
	events.Start("none", false)

	if fr == nil {
		runErr := srv.Run(ctx)
		events.Shutdown(runErr)
		if runErr != nil {
			return exitError
		}
		return exitOK
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	var wg sync.WaitGroup
	var stunErr, feedErr error

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer cancelRun()
		stunErr = srv.Run(runCtx)
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer cancelRun()
		feedErr = fr.Run(runCtx)
	}()

	wg.Wait()

	var exitErr error
	switch {
	case stunErr != nil:
		exitErr = stunErr
	case feedErr != nil && (ctx.Err() == nil || !errors.Is(feedErr, ctx.Err())):
		exitErr = feedErr
	}
	events.Shutdown(exitErr)
	if exitErr != nil {
		return exitError
	}
	return exitOK
}
