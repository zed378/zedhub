//go:build linux

package keys

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TestAB04_LimitReadKeyAtByteBoundary exercises readKeyAt directly at maxKeyFileBytes
// and maxKeyFileBytes+1 because identityFromRecords enforces fixed record sizes
// downstream (P1-02, AB-04).
func TestAB04_LimitReadKeyAtByteBoundary(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	dirFD, err := openStateDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Close(dirFD) }()

	atLimit := bytes.Repeat([]byte{'k'}, maxKeyFileBytes)
	if err := os.WriteFile(filepath.Join(dir, "at-limit.key"), atLimit, 0o600); err != nil {
		t.Fatal(err)
	}
	got, exists, err := readKeyAt(dirFD, "at-limit.key")
	if err != nil || !exists || len(got) != maxKeyFileBytes {
		t.Fatalf("readKeyAt(maxKeyFileBytes) = (len=%d exists=%t err=%v)", len(got), exists, err)
	}

	over := bytes.Repeat([]byte{'k'}, maxKeyFileBytes+1)
	if err := os.WriteFile(filepath.Join(dir, "over-limit.key"), over, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, exists, err := readKeyAt(dirFD, "over-limit.key"); !exists || err == nil {
		t.Fatalf("readKeyAt(maxKeyFileBytes+1) = (exists=%t err=%v), want error", exists, err)
	}
}
