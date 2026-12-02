// Command buildcheck supplies P0-05 static-link evidence; it is not a product command.
package main

import (
	"debug/elf"
	"errors"
	"fmt"
	"os"
)

func checkStatic(path string) (err error) {
	f, err := elf.Open(path)
	if err != nil {
		return fmt.Errorf("open ELF: %w", err)
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP {
			return fmt.Errorf("dynamic binary: PT_INTERP present")
		}
	}
	needed, err := f.DynValue(elf.DT_NEEDED)
	if err != nil {
		return fmt.Errorf("read DT_NEEDED: %w", err)
	}
	if len(needed) != 0 {
		return fmt.Errorf("dynamic binary: DT_NEEDED present")
	}
	return nil
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: buildcheck <Linux ELF binary> [...]")
		os.Exit(2)
	}
	failed := false
	for _, path := range os.Args[1:] {
		if err := checkStatic(path); err != nil {
			fmt.Fprintf(os.Stderr, "FAIL static: %s: %v\n", path, err)
			failed = true
		} else {
			fmt.Printf("PASS static: %s (no PT_INTERP or DT_NEEDED)\n", path)
		}
	}
	if failed {
		os.Exit(1)
	}
}
