package main

import (
	"context"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/zed378/zedhub/internal/cli"
)

var version = "dev" // set by scripts/build-all.sh (PG-64)

func main() {
	os.Exit(runMain())
}

func runMain() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return (cli.Runner{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Version: version}).Run(ctx, os.Args[1:])
}

func run(args []string, output io.Writer) int {
	return (cli.Runner{Stdout: output, Stderr: output, Version: version}).Run(context.Background(), args)
}
