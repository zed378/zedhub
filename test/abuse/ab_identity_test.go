package abuse

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/identity"
)

func TestAB21_IdentityErrorsExcludeInput(t *testing.T) {
	canary := "synthetic-identity-canary"
	for _, data := range [][]byte{
		[]byte(`{"` + canary + `":"` + canary + `"}`),
		bytes.Repeat([]byte(canary), 4097),
	} {
		_, err := identity.Parse(data)
		if err == nil || strings.Contains(err.Error(), canary) {
			t.Fatal("input leaked or invalid state accepted")
		}
	}
	if runtime.GOOS != "linux" {
		if _, err := identity.OpenFileStore(canary); !errors.Is(err, identity.ErrUnsupportedPlatform) {
			t.Fatal("unsupported platform accepted")
		}
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("ADR-101 requires root")
	}
	s, err := identity.OpenFileStore(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(context.Background(), canary); err == nil || strings.Contains(err.Error(), canary) {
		t.Fatal("load failure leaked input")
	}
}
