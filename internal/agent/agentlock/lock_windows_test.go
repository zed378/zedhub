//go:build windows

package agentlock

import (
	"testing"

	"github.com/zed378/zedhub/internal/agent/winfile"
)

func TestWindowsLockIsExclusive(t *testing.T) {
	dir := winfile.UseForTest(t)
	first, err := Acquire(dir)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := Acquire(dir); err == nil || second != nil {
		t.Fatal("two agents hold the lock")
	}
	if err := first.Release(); err != nil {
		t.Fatal(err)
	}
	again, err := Acquire(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := again.Release(); err != nil {
		t.Fatal(err)
	}
}
