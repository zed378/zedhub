//go:build !windows

package main

import (
	"context"
	"os"

	"github.com/zed378/zedhub/internal/agent/bootstrap"
)

func runMain() int { return runProcess(os.Args[1:], os.Stdout, os.Stderr) }

func platformInstall(context.Context, string) error { return bootstrap.ErrUnsupported }

func platformUninstall(context.Context) error { return bootstrap.ErrUnsupported }
