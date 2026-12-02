package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
)

const version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout))
}

func run(args []string, output io.Writer) int {
	flags := flag.NewFlagSet("zedhub", flag.ContinueOnError)
	flags.SetOutput(output)
	showVersion := flags.Bool("version", false, "print version and exit")
	flags.Usage = func() {
		_, _ = fmt.Fprintln(output, "Usage of zedhub:")
		flags.PrintDefaults()
	}

	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *showVersion {
		_, _ = fmt.Fprintf(output, "zedhub %s\n", version)
		return 0
	}
	flags.Usage()
	return 0
}
