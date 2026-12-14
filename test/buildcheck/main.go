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
	if f.Class != elf.ELFCLASS64 || f.Data != elf.ELFDATA2LSB || (f.Machine != elf.EM_X86_64 && f.Machine != elf.EM_AARCH64) {
		return fmt.Errorf("unsupported controller or relay target: %v %v %v", f.Class, f.Data, f.Machine)
	}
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
	if f.Type != elf.ET_EXEC && (f.Type != elf.ET_DYN || f.Entry == 0) {
		return fmt.Errorf("expected executable ELF, got %v with entry %#x", f.Type, f.Entry)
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
