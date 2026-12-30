//go:build linux || darwin

package bootstrap

import (
	"os"
	"testing"
)

func TestAB20_KeyRotationStagingPermissions(t *testing.T) {
	r, _ := newTestRekey(t)
	entries, err := os.ReadDir(r.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || info.Mode().Perm()&0o077 != 0 {
			t.Fatalf("%s is open to other users: %v", e.Name(), info.Mode())
		}
	}
	dir, err := os.Stat(r.stateDir)
	if err != nil || dir.Mode().Perm() != 0o700 {
		t.Fatal("state directory is open to other users")
	}
}
