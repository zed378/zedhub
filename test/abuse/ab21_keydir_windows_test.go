//go:build windows

package abuse

import (
	"errors"
	"os"
	"testing"

	"github.com/zed378/zedhub/internal/agent/winfile"
)

func testKeyStateDir(t *testing.T) string {
	t.Helper()
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatalf("os.UserCacheDir: %v", err)
	}
	probe, err := os.MkdirTemp(cache, "zedhub-probe-")
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			t.Skip("winfile.UseForTest requires write access to LocalAppData (denied in this environment)")
		}
		t.Fatalf("probe LocalAppData: %v", err)
	}
	_ = os.RemoveAll(probe)
	return winfile.UseForTest(t)
}
