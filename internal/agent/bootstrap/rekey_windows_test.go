//go:build windows

package bootstrap

import (
	"os"
	"testing"

	"github.com/zed378/zedhub/internal/agent/winfile"
)

func TestAB20_KeyRotationStagingPermissions(t *testing.T) {
	r, _ := newTestRekey(t)
	dir, err := winfile.OpenProtected(r.stateDir, false)
	if err != nil {
		t.Fatalf("state directory is open to other users: %v", err)
	}
	defer func() {
		if err := dir.Close(); err != nil {
			t.Error(err)
		}
	}()
	entries, err := os.ReadDir(r.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if err := dir.Verify(e.Name()); err != nil {
			t.Fatalf("%s is open to other users: %v", e.Name(), err)
		}
	}
}
