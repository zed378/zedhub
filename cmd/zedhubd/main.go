package main

import (
	"context"
	"io"
	"os"

	"github.com/zed378/zedhub/internal/agent/bootstrap"
)

func main() {
	os.Exit(runProcess(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, out io.Writer) int {
	return runProcess(args, out, out)
}

func runProcess(args []string, stdout, stderr io.Writer) int {
	return runWithSignals(args, stdout, stderr, runBootstrap)
}

func runBootstrap(ctx context.Context, configPath, socketPath string, stderr io.Writer) error {
	return bootstrap.Run(ctx, bootstrap.Options{ConfigPath: configPath, SocketPath: socketPath, Stderr: stderr})
}
