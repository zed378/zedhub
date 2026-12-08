//go:build linux

package admin

import (
	"path/filepath"
	"testing"
)

// P1-03/ADR-070: canonical local storage paths must remain stable when the
// host guard normalizes them again; this target performs no filesystem writes.
func FuzzStoragePathNormalization(f *testing.F) {
	for _, path := range []string{"", "/", ".", "/var/lib/zedhub/controller.db", "/var/lib/../lib/zedhub/controller.db", "\x00"} {
		f.Add(path)
	}
	f.Fuzz(func(t *testing.T, path string) {
		if len(path) > 4096 {
			return
		}
		clean, err := normalizeAbsolutePath(path)
		if err != nil {
			if clean != "" {
				t.Fatal("failed normalization returned a path")
			}
			return
		}
		if !filepath.IsAbs(clean) || clean != filepath.Clean(clean) || clean == "/" {
			t.Fatal("normalization returned an unsafe path form")
		}
		again, err := normalizeAbsolutePath(clean)
		if err != nil || again != clean {
			t.Fatal("storage path normalization is not idempotent")
		}
	})
}
