//go:build darwin

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"github.com/zed378/zedhub/internal/agent/bootstrap"
	"github.com/zed378/zedhub/internal/agent/config"
	"github.com/zed378/zedhub/internal/agent/hostdns"
	"github.com/zed378/zedhub/internal/agent/launchd"
)

var platformServiceText = serviceText{
	folder: "/Library/Zedhub/bin", installed: "service installed; launchd has been asked to start it; check the service status and log",
}

func runMain() int { return runProcess(os.Args[1:], os.Stdout, os.Stderr) }

func platformInstall(ctx context.Context, configPath string) error {
	program, err := os.Executable()
	if err != nil || launchd.CheckProgram(program) != nil {
		return errProgram
	}
	// ADR-223: launchd must not depend on the installing shell's working folder.
	configPath, err = filepath.Abs(configPath)
	if err != nil {
		return bootstrap.ErrConfig
	}
	if _, err := config.Load(configPath); err != nil {
		return bootstrap.ErrConfig
	}
	return serviceError(launchd.Install(ctx, program, configPath))
}

func platformUninstall(ctx context.Context) error {
	return uninstallAndRestore(ctx, func(ctx context.Context) error {
		return serviceError(launchd.Uninstall(ctx))
	}, hostdns.New(hostdns.Options{StateDir: config.DefaultStateDir}).Restore)
}

func serviceError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, launchd.ErrDenied):
		return errDenied
	case errors.Is(err, launchd.ErrExists):
		return errInstalled
	case errors.Is(err, launchd.ErrMissing):
		return errNotInstalled
	case errors.Is(err, launchd.ErrBusy):
		return errBusy
	case errors.Is(err, launchd.ErrProgram):
		return errProgram
	default:
		return errors.New("service manager")
	}
}
