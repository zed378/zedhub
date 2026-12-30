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

	"github.com/zed378/zedhub/internal/controller/admin"
	"github.com/zed378/zedhub/internal/controller/serve"
)

var version = "dev" // set by scripts/build-all.sh (PG-64)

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
	if len(args) > 0 && args[0] == "serve" {
		if err := serve.ValidateArgs(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				const usage = "Usage: zedhub-controller serve --controller-id ID --pepper-file PATH --tls-cert PATH --tls-key PATH [flags]\n"
				if n, err := io.WriteString(stdout, usage); err != nil || n != len(usage) {
					return admin.ExitError
				}
				return admin.ExitOK
			}
			serve.NewEventLogger(stderr).Start(err)
			_, _ = fmt.Fprintln(stderr, serve.ErrConfiguration)
			return admin.ExitUsage
		}
	}
	return admin.Run(ctx, args, stdout, stderr, version)
}
