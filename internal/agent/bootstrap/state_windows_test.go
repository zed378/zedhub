//go:build windows

package bootstrap

import (
	"testing"

	"github.com/zed378/zedhub/internal/agent/winfile"
)

func testStateDir(t *testing.T) string {
	t.Helper()
	return winfile.UseForTest(t)
}

func resetStateDir(t *testing.T) string {
	t.Helper()
	state := testStateDir(t)
	dir, err := winfile.OpenProtected(state, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := dir.Close(); err != nil {
		t.Fatal(err)
	}
	return state
}
