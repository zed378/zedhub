//go:build !windows

package abuse

import (
	"path/filepath"
	"testing"
)

func stateDir(t *testing.T) string { return filepath.Join(t.TempDir(), "state") }
