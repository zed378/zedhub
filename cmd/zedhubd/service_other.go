//go:build !windows && !darwin

package main

import (
	"context"
	"os"

	"github.com/zed378/zedhub/internal/agent/bootstrap"
)

var platformServiceText = serviceText{
	folder: "a root-owned program directory", installed: "service installed",
}

func runMain() int { return runProcess(os.Args[1:], os.Stdout, os.Stderr) }

func platformInstall(context.Context, string) error { return bootstrap.ErrUnsupported }

func platformUninstall(context.Context) error { return bootstrap.ErrUnsupported }
