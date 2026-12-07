package admin

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/store"
)

func TestAB21_AuditAdminDependencyErrors(t *testing.T) {
	const canary = "synthetic-unrecognized-secret"
	for _, err := range []error{errors.New(canary), fmt.Errorf("%s: %w", canary, store.ErrInvalidInput)} {
		var out bytes.Buffer
		if code := handleExitError(err, &out); code != exitCodeForError(err) {
			t.Error("exit classification changed")
		}
		if strings.Contains(out.String(), canary) {
			t.Error("admin diagnostic exposed dependency text")
		}
	}
}

func TestAB21_AuditTestingPepperBound(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pepper")
	guard := NewHostGuardForTesting(func() int { return 0 })
	for _, size := range []int{pepper.Size, pepper.Size + 1, 1 << 20} {
		if err := os.WriteFile(path, bytes.Repeat([]byte{1}, size), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := guard.LoadPepper(path, "")
		if (err == nil) != (size == pepper.Size) {
			t.Fatalf("size %d: %v", size, err)
		}
	}
}
