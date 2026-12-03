//go:build windows

package keys

import "testing"

func TestLoadOrCreateWindowsReturnsUnsupported(t *testing.T) {
	if _, err := LoadOrCreate(t.TempDir()); err != ErrUnsupportedStorage {
		t.Fatalf("expected explicit unsupported-storage error, got %v", err)
	}
}
