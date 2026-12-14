package main

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStaticGoBinary(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) { testStaticGoBinary(t, arch) })
	}
}

func testStaticGoBinary(t *testing.T, arch string) {
	dir := t.TempDir()
	source := filepath.Join(dir, "main.go")
	if err := os.WriteFile(source, []byte("package main\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-buildvcs=false", "-o", filepath.Join(dir, "static"), source)
	for _, value := range os.Environ() {
		key, _, _ := strings.Cut(value, "=")
		if !strings.EqualFold(key, "GOOS") && !strings.EqualFold(key, "GOARCH") && !strings.EqualFold(key, "CGO_ENABLED") && !strings.EqualFold(key, "GOFLAGS") {
			cmd.Env = append(cmd.Env, value)
		}
	}
	cmd.Env = append(cmd.Env, "GOTOOLCHAIN=local", "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0", "GOFLAGS=")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fixture: %v: %s", err, out)
	}
	if err := checkStatic(filepath.Join(dir, "static")); err != nil {
		t.Fatal(err)
	}
}

func TestRejectIncompatibleELF(t *testing.T) {
	for _, tc := range []struct {
		name    string
		kind    elf.Type
		machine elf.Machine
		want    string
	}{
		{"relocatable", elf.ET_REL, elf.EM_X86_64, "expected executable ELF"},
		{"unsupported-target", elf.ET_EXEC, elf.EM_RISCV, "unsupported controller or relay target"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := elfFixture(t, false, false)
			binary.LittleEndian.PutUint16(data[16:], uint16(tc.kind))
			binary.LittleEndian.PutUint16(data[18:], uint16(tc.machine))
			path := filepath.Join(t.TempDir(), "fixture")
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := checkStatic(path); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %s rejection", err, tc.want)
			}
		})
	}
}

func TestRejectDynamicAndInvalid(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []byte
		want string
	}{
		{"interpreter", elfFixture(t, true, false), "PT_INTERP"},
		{"needed", elfFixture(t, false, true), "DT_NEEDED"},
		{"invalid", []byte("not an ELF"), "open ELF"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "fixture")
			if err := os.WriteFile(path, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := checkStatic(path); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %s rejection", err, tc.want)
			}
		})
	}
	if err := checkStatic(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing binary accepted")
	}
}

// P0-05 fixtures isolate each dynamic-link marker without a C compiler or host ELF dependency.
func elfFixture(t *testing.T, interp, needed bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	write := func(v any) {
		if err := binary.Write(&buf, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	h := elf.Header64{Type: uint16(elf.ET_EXEC), Machine: uint16(elf.EM_X86_64), Version: 1, Ehsize: 64, Phoff: 64, Phentsize: 56, Phnum: 1, Shoff: 120, Shentsize: 64, Shnum: 3, Shstrndx: 1}
	copy(h.Ident[:], []byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), 1})
	write(h)
	p := elf.Prog64{Type: uint32(elf.PT_LOAD)}
	if interp {
		p.Type = uint32(elf.PT_INTERP)
	}
	write(p)
	names := []byte("\x00.shstrtab\x00.dynamic\x00")
	write(elf.Section64{})
	write(elf.Section64{Name: 1, Type: uint32(elf.SHT_STRTAB), Off: 312, Size: uint64(len(names))})
	write(elf.Section64{Name: 11, Type: uint32(elf.SHT_DYNAMIC), Off: 312 + uint64(len(names)), Size: 32, Entsize: 16})
	buf.Write(names)
	if needed {
		write(elf.Dyn64{Tag: int64(elf.DT_NEEDED), Val: 1})
	} else {
		write(elf.Dyn64{})
	}
	write(elf.Dyn64{})
	return buf.Bytes()
}
