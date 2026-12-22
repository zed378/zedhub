//go:build linux

package pepper

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestAB04_LimitPepperFileOversizeBoundary complements TestLoadFile_ADR076Rules by
// checking Size+1 alongside the existing Size and Size-1 cases (ADR-076, AB-04).
func TestAB04_LimitPepperFileOversizeBoundary(t *testing.T) {
	base := t.TempDir()
	dbDir := filepath.Join(base, "db")
	secretDir := filepath.Join(base, "secrets")
	if err := os.MkdirAll(dbDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(secretDir, 0o700); err != nil {
		t.Fatal(err)
	}
	overPath := filepath.Join(secretDir, "over.key")
	// Synthetic non-secret byte pattern.
	if err := os.WriteFile(overPath, bytes.Repeat([]byte{0x42}, Size+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadFileWithOwner(overPath, dbDir, uint32(os.Geteuid())); !errors.Is(err, ErrInvalidFile) {
		t.Fatalf("pepper Size+1 err = %v, want ErrInvalidFile", err)
	}
}
