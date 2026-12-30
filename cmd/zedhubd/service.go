package main

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/zed378/zedhub/internal/agent/bootstrap"
)

// These carry fixed text for the terminal, never a cause or a path (AB-21).
var (
	errProgram      = errors.New("other users can change the program or its folder; use a folder such as Program Files")
	errDriver       = errors.New("wintun.dll next to the program is missing or not the expected release")
	errDenied       = errors.New("administrator rights are required")
	errInstalled    = errors.New("the service is already installed")
	errNotInstalled = errors.New("the service is not installed")
	errBusy         = errors.New("the service did not stop; nothing was removed")
	errDNSRule      = errors.New("the service is gone, but its DNS rule is not; run the command again as administrator")
)

// Tests replace these, because the real ones change the computer.
var (
	installService   = platformInstall
	uninstallService = platformUninstall
)

func runInstall(ctx context.Context, configPath string, stdout, stderr io.Writer) int {
	return reportService(installService(ctx, configPath), "service installed; start it with: sc.exe start zedhubd", stdout, stderr)
}

func runUninstall(ctx context.Context, stdout, stderr io.Writer) int {
	return reportService(uninstallService(ctx), "service removed; the configuration and the node identity stay", stdout, stderr)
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
