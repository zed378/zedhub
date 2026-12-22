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
	"syscall"

	"github.com/zed378/zedhub/internal/relay/config"
	"github.com/zed378/zedhub/internal/relay/stunserver"
)

const (
	exitOK    = 0
	exitError = 1
	exitUsage = 2
)

var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := runWithDeps(ctx, argsOrEmpty(), os.Stdout, os.Stderr, config.Load, openSTUNServer)
	stop()
	os.Exit(code)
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
	return runWithDeps(context.Background(), args, stdout, stderr, config.Load, openSTUNServer)
}

func runWithDeps(
	ctx context.Context,
	args []string,
	stdout, stderr io.Writer,
	loadCfg func(string) (*config.Config, error),
	openSrv func(*config.Config) (*stunserver.Server, error),
) int {
	if ctx == nil {
		ctx = context.Background()
	}
	flags := flag.NewFlagSet("zedhub-relay", flag.ContinueOnError)
	// AB-21: flag errors may contain credentials misplaced in names or values.
	flags.SetOutput(io.Discard)
	var cfgPath singleStringFlag
	flags.Var(&cfgPath, "config", "path to strict JSON relay configuration")
	showVersion := flags.Bool("version", false, "print version and exit")
	var help bool
	flags.BoolVar(&help, "help", false, "print help and exit")
	flags.BoolVar(&help, "h", false, "print help and exit")
	flags.Usage = func() {
		_, _ = fmt.Fprintln(flags.Output(), "Usage: zedhub-relay [--config path] [--version] [--help]")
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
	cfg, err := loadCfg(cfgPath.value)
	if err != nil {
		reason := "config"
		if errors.Is(err, config.ErrUnsupported) {
			reason = "unsupported"
		}
		events.Start(reason, true)
		return exitError
	}
	srv, err := openSrv(cfg)
	if err != nil {
		events.Listen("listen", true)
		events.Start("listen", true)
		return exitError
	}
	events.Listen("none", false)
	events.Start("none", false)
	runErr := srv.Run(ctx)
	events.Shutdown(runErr)
	if runErr != nil {
		return exitError
	}
	return exitOK
}
