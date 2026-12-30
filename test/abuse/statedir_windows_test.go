//go:build windows

package abuse

import (
	"testing"

	"github.com/zed378/zedhub/internal/agent/winfile"
)

func stateDir(t *testing.T) string { return winfile.UseForTest(t) }
