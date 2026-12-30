//go:build windows

package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows/svc"

	"github.com/zed378/zedhub/internal/agent/bootstrap"
	"github.com/zed378/zedhub/internal/agent/config"
	"github.com/zed378/zedhub/internal/agent/hostdns"
	"github.com/zed378/zedhub/internal/agent/wg"
	"github.com/zed378/zedhub/internal/agent/winfile"
	"github.com/zed378/zedhub/internal/agent/winservice"
)

func runMain() int {
	service, err := svc.IsWindowsService()
	if err != nil || !service {
		return runProcess(os.Args[1:], os.Stdout, os.Stderr)
	}
	err = winservice.Run(func(ctx context.Context, diagnostics io.Writer) int {
		return runWith(ctx, os.Args[1:], io.Discard, diagnostics, runBootstrap)
	})
	if err != nil {
		return 1
	}
	return 0
}

// platformInstall refuses everything that would fail or be unsafe later, when
// SYSTEM runs the program without anybody watching.
func platformInstall(_ context.Context, configPath string) error {
	program, err := os.Executable()
	if err != nil {
		return errProgram
	}
	if winfile.CheckProgram(program) != nil {
		return errProgram
	}
	if wg.CheckDriver() != nil {
		return errDriver
	}
	// The service manager starts programs in another folder.
	configPath, err = filepath.Abs(configPath)
	if err != nil {
		return bootstrap.ErrConfig
	}
	if _, err := config.Load(configPath); err != nil {
		return bootstrap.ErrConfig
	}
	return serviceError(winservice.Install(program, "--config", configPath))
}

func platformUninstall(ctx context.Context) error {
	err := serviceError(winservice.Uninstall(ctx))
	if err != nil && !errors.Is(err, errNotInstalled) {
		return err
	}
	// A crashed agent can leave its rule, which would break name lookups. This
	// also runs without a service, so that the command can be repeated.
	if hostdns.New(hostdns.Options{}).Restore(ctx) != nil {
		return errDNSRule
	}
	return err
}

func serviceError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, winservice.ErrDenied):
		return errDenied
	case errors.Is(err, winservice.ErrExists):
		return errInstalled
	case errors.Is(err, winservice.ErrMissing):
		return errNotInstalled
	case errors.Is(err, winservice.ErrBusy):
		return errBusy
	default:
		return errors.New("service manager")
	}
}
