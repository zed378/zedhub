package main

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/zed378/zedhub/internal/agent/bootstrap"
)

type serviceText struct {
	folder    string
	installed string
}

// These carry fixed text for the terminal, never a cause or a path (AB-21).
var (
	errProgram      = errors.New("the program path or its permissions are unsafe; use a protected folder such as " + platformServiceText.folder)
	errDriver       = errors.New("wintun.dll next to the program is missing or not the expected release")
	errDenied       = errors.New("administrator rights are required")
	errInstalled    = errors.New("the service is already installed")
	errNotInstalled = errors.New("the service is not installed")
	errBusy         = errors.New("the service did not stop; nothing was removed")
	errDNSRule      = errors.New("the service is gone, but DNS cleanup is incomplete; run the command again as administrator")
)

// Tests replace these, because the real ones change the computer.
var (
	installService   = platformInstall
	uninstallService = platformUninstall
)

func runInstall(ctx context.Context, configPath string, stdout, stderr io.Writer) int {
	return reportService(installService(ctx, configPath), platformServiceText.installed, stdout, stderr)
}

func runUninstall(ctx context.Context, stdout, stderr io.Writer) int {
	return reportService(uninstallService(ctx), "service removed; the configuration and the node identity stay", stdout, stderr)
}

func uninstallAndRestore(ctx context.Context, remove, restore func(context.Context) error) error {
	err := remove(ctx)
	if err != nil && !errors.Is(err, errNotInstalled) {
		return err
	}
	// ADR-223/ADR-220: repeat cleanup even when a previous removal stopped halfway.
	if restore(ctx) != nil {
		return errDNSRule
	}
	return err
}

func reportService(err error, success string, stdout, stderr io.Writer) int {
	if err == nil {
		if _, err := fmt.Fprintln(stdout, "zedhubd: "+success); err != nil {
			return 1
		}
		return 0
	}
	message := "the service manager refused the change"
	switch {
	case errors.Is(err, bootstrap.ErrUnsupported):
		message = "unsupported operating system"
	case errors.Is(err, bootstrap.ErrConfig):
		message = "invalid agent configuration"
	default:
		for _, known := range []error{errProgram, errDriver, errDenied, errInstalled, errNotInstalled, errBusy, errDNSRule} {
			if errors.Is(err, known) {
				message = known.Error()
			}
		}
	}
	_, _ = fmt.Fprintln(stderr, "zedhubd: "+message)
	return 1
}
