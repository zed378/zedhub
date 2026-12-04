package main

import (
	"fmt"
	"io"
	"os"
)

const version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout))
}

func run(args []string, out io.Writer) int {
	if len(args) == 1 {
		switch args[0] {
		case "--version", "-version":
			if _, err := fmt.Fprintf(out, "zedhubd version %s\n", version); err != nil {
				return 1
			}
			return 0
		case "--help", "-h":
			if _, err := fmt.Fprintln(out, "Usage: zedhubd [--version|-version|--help]"); err != nil {
				return 1
			}
			return 0
		}
	}

	if _, err := fmt.Fprintln(out, "zedhubd: daemon startup unavailable: identity configuration and node-key handoff are incomplete"); err != nil {
		return 1
	}
	return 1
}
