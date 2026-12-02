package main

import (
	"flag"
	"fmt"
	"io"
	"os"
)

const commandName = "zerohub-controller"

var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet(commandName, flag.ContinueOnError)
	flags.SetOutput(stderr)

	var showHelp bool
	var showVersion bool
	flags.BoolVar(&showHelp, "help", false, "Print help and exit")
	flags.BoolVar(&showVersion, "version", false, "Print version and exit")
	flags.Usage = func() {
		_, _ = fmt.Fprintf(stdout, "Usage: %s [flags]\n\nFlags:\n", commandName)
		flags.SetOutput(stdout)
		flags.PrintDefaults()
		flags.SetOutput(stderr)
	}

	if err := flags.Parse(args); err != nil {
		return 2
	}
	if showHelp {
		flags.Usage()
		return 0
	}
	if showVersion {
		if _, err := fmt.Fprintf(stdout, "%s %s\n", commandName, version); err != nil {
			return 1
		}
	}

	return 0
}
