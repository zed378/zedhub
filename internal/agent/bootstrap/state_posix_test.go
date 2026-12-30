//go:build linux || darwin

package bootstrap

import (
	"os"
	"path/filepath"
	"testing"
)

func testStateDir(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "state")
}

func resetStateDir(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("state storage requires root (ADR-038)")
	}
	state := testStateDir(t)
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	return state
}
