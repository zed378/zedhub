package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/zed378/zedhub/internal/agent/bootstrap"
	"github.com/zed378/zedhub/internal/agent/config"
)

var version = "dev" // set by scripts/build-all.sh (PG-64)

type bootstrapRunner func(context.Context, string, string, io.Writer) error

// resetRunner removes the identity of a stopped agent (ADR-162).
type resetRunner func(context.Context, string) error

// defaultConfigPath is used when --config is omitted (ADR-112).
var defaultConfigPath = config.DefaultPath

func runWithSignals(args []string, stdout, stderr io.Writer, start bootstrapRunner) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runWith(ctx, args, stdout, stderr, start)
}

func runWith(ctx context.Context, args []string, stdout, stderr io.Writer, start bootstrapRunner) int {
	return runCommand(ctx, args, stdout, stderr, start, bootstrap.ResetIdentity, bootstrap.ClearExit)
}

func runCommand(ctx context.Context, args []string, stdout, stderr io.Writer, start bootstrapRunner, reset, clearExit resetRunner) int {
	flags := flag.NewFlagSet("zedhubd", flag.ContinueOnError)
	// AB-21: flag errors may contain arbitrary argument values.
	flags.SetOutput(io.Discard)
	var configPath, socketPath string
	var showVersion, showHelp, resetIdentity, endExit, install, uninstall bool
	flags.StringVar(&configPath, "config", defaultConfigPath, "agent configuration path (ADR-112)")
	flags.StringVar(&socketPath, "socket", "", "local control socket path")
	flags.BoolVar(&resetIdentity, "reset-identity", false, "remove this node's identity and keys, then exit (ADR-162)")
	flags.BoolVar(&endExit, "clear-exit", false, "stop using the selected exit node, then exit (ADR-216)")
	flags.BoolVar(&install, "install-service", false, "install the system service, then exit (ADR-218, ADR-223)")
	flags.BoolVar(&uninstall, "uninstall-service", false, "stop and remove the system service, then exit (ADR-218, ADR-223)")
	flags.BoolVar(&showVersion, "version", false, "show version")
	flags.BoolVar(&showHelp, "help", false, "show help")
	flags.BoolVar(&showHelp, "h", false, "show help")
	invalid := flags.Parse(args) != nil || flags.NArg() != 0
	actions := 0
	for _, chosen := range []bool{resetIdentity, endExit, install, uninstall} {
		if chosen {
			actions++
		}
	}
	invalid = invalid || actions > 1
	flags.Visit(func(f *flag.Flag) {
		// These do not use the option, so naming it is a mistaken command.
		if f.Name == "socket" && actions > 0 || f.Name == "config" && uninstall {
			invalid = true
		}
		if (f.Name == "config" || f.Name == "socket") && f.Value.String() == "" {
			invalid = true
		}
	})
	if invalid {
		if _, err := fmt.Fprintln(stderr, "zedhubd: invalid command usage; use --help"); err != nil {
			return 2
		}
		return 2
	}
	if showHelp {
		if _, err := fmt.Fprintln(stdout, "Usage: zedhubd [--config path] [--socket path]\n       zedhubd --reset-identity [--config path]   remove this node's identity and keys (daemon stopped)\n       zedhubd --clear-exit [--config path]       stop using the selected exit node (daemon stopped)\n       zedhubd --install-service [--config path]  install the system service (administrator/root)\n       zedhubd --uninstall-service                stop and remove the system service (administrator/root)\n       zedhubd [--version|-version|--help]"); err != nil {
			return 1
		}
		return 0
	}
	if showVersion {
		if _, err := fmt.Fprintf(stdout, "zedhubd version %s\n", version); err != nil {
			return 1
		}
		return 0
	}
	if resetIdentity {
		return runReset(ctx, configPath, stdout, stderr, reset)
	}
	if endExit {
		return runClearExit(ctx, configPath, stdout, stderr, clearExit)
	}
	if install {
		return runInstall(ctx, configPath, stdout, stderr)
	}
	if uninstall {
		return runUninstall(ctx, stdout, stderr)
	}
	if err := start(ctx, configPath, socketPath, stderr); err != nil {
		// ADR-098: bootstrap owns cleanup. Never hide a joined cleanup failure
		// merely because it also contains the process cancellation error.
		if err == context.Canceled && ctx.Err() != nil {
			return 0
		}
		// AB-21: arbitrary causes can carry configuration or credential data.
		message := "zedhubd: daemon startup or shutdown failed"
		switch {
		case errors.Is(err, bootstrap.ErrShutdown):
			message = "zedhubd: daemon shutdown incomplete"
		case errors.Is(err, bootstrap.ErrUnsupported):
			message = "zedhubd: unsupported operating system"
		case errors.Is(err, bootstrap.ErrConfig):
			message = "zedhubd: invalid agent configuration"
		case errors.Is(err, bootstrap.ErrLock):
			message = "zedhubd: state directory unavailable or already held"
		case errors.Is(err, bootstrap.ErrResetIncomplete):
			message = "zedhubd: identity reset incomplete; run --reset-identity again"
		}
		if _, writeErr := fmt.Fprintln(stderr, message); writeErr != nil {
			return 1
		}
		return 1
	}
	return 0
}

func runReset(ctx context.Context, configPath string, stdout, stderr io.Writer, reset resetRunner) int {
	err := reset(ctx, configPath)
	if err == nil {
		if _, err := fmt.Fprintln(stdout, "zedhubd: no node identity remains; start zedhubd and enroll with a new pre-auth key"); err != nil {
			return 1
		}
		return 0
	}
	// AB-21: only fixed text; causes can carry paths.
	message := "zedhubd: identity reset failed"
	switch {
	case errors.Is(err, bootstrap.ErrUnsupported):
		message = "zedhubd: unsupported operating system"
	case errors.Is(err, bootstrap.ErrConfig):
		message = "zedhubd: invalid agent configuration"
	case errors.Is(err, bootstrap.ErrLock):
		message = "zedhubd: state directory unavailable or held; stop zedhubd first"
	case errors.Is(err, bootstrap.ErrResetRefused):
		message = "zedhubd: identity reset refused; nothing was removed"
	case errors.Is(err, bootstrap.ErrResetIncomplete):
		message = "zedhubd: identity reset incomplete; run --reset-identity again"
	}
	_, _ = fmt.Fprintln(stderr, message)
	return 1
}

func runClearExit(ctx context.Context, configPath string, stdout, stderr io.Writer, clearExit resetRunner) int {
	err := clearExit(ctx, configPath)
	if err == nil {
		if _, err := fmt.Fprintln(stdout, "zedhubd: no exit node is selected; internet traffic leaves this host directly"); err != nil {
			return 1
		}
		return 0
	}
	// AB-21: only fixed text; causes can carry paths.
	message := "zedhubd: clearing the exit node failed; internet traffic can still be blocked"
	switch {
	case errors.Is(err, bootstrap.ErrUnsupported):
		message = "zedhubd: unsupported operating system"
	case errors.Is(err, bootstrap.ErrConfig):
		message = "zedhubd: invalid agent configuration"
	case errors.Is(err, bootstrap.ErrLock):
		message = "zedhubd: state directory unavailable or held; stop zedhubd first, or use: zedhub exit clear"
	}
	_, _ = fmt.Fprintln(stderr, message)
	return 1
}
