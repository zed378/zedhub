//go:build !linux && !windows && !darwin

package keys

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// P1-02/AB-10: unsupported custody must not create unprotected key material.
func TestAB10_OtherPlatformStorageRefused(t *testing.T) {
	dir := t.TempDir()
	for _, path := range []string{dir, filepath.Join(dir, "absent")} {
		t.Run(filepath.Base(path), func(t *testing.T) {
			id, err := LoadOrCreate(path)
			if id != nil || !errors.Is(err, ErrUnsupportedStorage) {
				t.Fatalf("got %v; want unsupported storage", err)
			}
		})
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatal("unsupported storage mutated state")
	}
}
