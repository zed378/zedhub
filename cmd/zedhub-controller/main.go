package main

import (
	"context"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/zed378/zedhub/internal/controller/admin"
)

var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(argsOrEmpty(), os.Stdout, os.Stderr, ctx)
	stop()
	os.Exit(code)
}

func argsOrEmpty() []string {
	if len(os.Args) <= 1 {
		return nil
	}
	return os.Args[1:]
}

func run(args []string, stdout, stderr io.Writer, ctxOpt ...context.Context) int {
	ctx := context.Background()
	if len(ctxOpt) > 0 && ctxOpt[0] != nil {
		ctx = ctxOpt[0]
	}
	return admin.Run(ctx, args, stdout, stderr, version)
}
