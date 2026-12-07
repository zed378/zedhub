//go:build linux

package serve

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// AB-05: the byte ceiling must not leave startup blocked opening a FIFO.
func TestAB05_AuditTLSFIFO(t *testing.T) {
	if path := os.Getenv("ZEDHUB_U250_TLS_FIFO"); path != "" {
		if data, err := ReadTLSFile(path); err == nil || data != nil {
			t.Fatal("FIFO accepted as TLS input")
		}
		return
	}
	path := filepath.Join(t.TempDir(), "tls-fifo")
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestAB05_AuditTLSFIFO$")
	cmd.Env = append(os.Environ(), "ZEDHUB_U250_TLS_FIFO="+path)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("FIFO refusal failed: %v %s", err, output)
	}
}
