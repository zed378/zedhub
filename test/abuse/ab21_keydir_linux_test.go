//go:build linux

package abuse

import (
	"path/filepath"
	"testing"
)

func testKeyStateDir(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "state")
}
