//go:build linux

package config

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// AB-20: a FIFO must be refused before open can wait for another process.
func TestAB20_AuditConfigFIFO(t *testing.T) {
	if path := os.Getenv("ZEDHUB_U250_FIFO"); path != "" {
		if _, err := readRootConfig(path); err == nil {
			t.Fatal("FIFO accepted as config")
		}
		if err := verifyRootFile(path, 4096, false); err == nil {
			t.Fatal("FIFO accepted as reference")
		}
		return
	}
	path := filepath.Join(t.TempDir(), "config-fifo")
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestAB20_AuditConfigFIFO$")
	cmd.Env = append(os.Environ(), "ZEDHUB_U250_FIFO="+path)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("FIFO refusal failed: %v %s", err, output)
	}
}
