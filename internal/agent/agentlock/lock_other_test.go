//go:build !linux && !windows && !darwin

package agentlock

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestUnsupportedDoesNotMutate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	lock, err := Acquire(dir)
	if lock != nil || !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Acquire = %v, %v; want unsupported", lock, err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unsupported platform mutated state")
	}
}
