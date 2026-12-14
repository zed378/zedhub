package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"
)

var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("zedhub-relay", flag.ContinueOnError)
	// AB-21: flag errors may contain credentials misplaced in names or values.
	flags.SetOutput(io.Discard)
	showVersion := flags.Bool("version", false, "print version and exit")
	var help bool
	flags.BoolVar(&help, "help", false, "print help and exit")
	flags.BoolVar(&help, "h", false, "print help and exit")
	flags.Usage = func() {
		_, _ = fmt.Fprintln(flags.Output(), "Usage: zedhub-relay [--version] [--help]")
		_, _ = fmt.Fprintln(flags.Output(), "P0-01 scaffold; relay services are not implemented.")
		flags.PrintDefaults()
	}
	// P0-01 provides executable scaffolding without opening network listeners.
	if err := flags.Parse(args); err != nil {
		_, _ = fmt.Fprintln(stderr, "zedhub-relay: invalid arguments")
		return 2
	}
	if flags.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "zedhub-relay: unexpected positional arguments")
		return 2
	}
	if *showVersion && !help {
		line := "zedhub-relay " + version + "\n"
		if n, err := io.WriteString(stdout, line); err != nil || n != len(line) {
			return 1
		}
		return 0
	}
	// P0-01, AB-21: render fixed help before writing so flag.PrintDefaults
	// cannot hide a destination failure or expose its error text.
	var usage bytes.Buffer
	flags.SetOutput(&usage)
	flags.Usage()
	if _, err := io.Copy(stdout, &usage); err != nil {
		return 1
	}
	return 0
}
