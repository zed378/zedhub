package main

import (
	"flag"
	"fmt"
	"io"
	"os"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("zerohub-relay", flag.ContinueOnError)
	flags.SetOutput(stderr)
	version := flags.Bool("version", false, "print version and exit")
	var help bool
	flags.BoolVar(&help, "help", false, "print help and exit")
	flags.BoolVar(&help, "h", false, "print help and exit")
	flags.Usage = func() {
		_, _ = fmt.Fprintln(flags.Output(), "Usage: zerohub-relay [--version] [--help]")
		_, _ = fmt.Fprintln(flags.Output(), "P0-01 scaffold; relay services are not implemented.")
		flags.PrintDefaults()
	}
	// P0-01 provides executable scaffolding without opening network listeners.
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "zerohub-relay: unexpected positional arguments")
		return 2
	}
	if *version && !help {
		if _, err := fmt.Fprintln(stdout, "zerohub-relay dev"); err != nil {
			return 1
		}
		return 0
	}
	flags.SetOutput(stdout)
	flags.Usage()
	return 0
}
