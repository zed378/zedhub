package abuse

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/serve"
	"github.com/zed378/zedhub/internal/controller/store"
)

// AB-05, AB-21: ADR-121 bounds host trust input without exposing its path/content.
func TestAB05_ControllerTrustFileBoundary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "synthetic-trust-canary.pem")
	for _, size := range []int{65536, 65537} {
		if err := os.WriteFile(path, bytes.Repeat([]byte("x"), size), 0600); err != nil {
			t.Fatal(err)
		}
		got, err := serve.ReadTLSFile(path)
		if size == 65536 {
			if err != nil || len(got) != size {
				t.Fatalf("exact limit refused: %v", err)
			}
		} else if !errors.Is(err, store.ErrInvalidInput) || got != nil || strings.Contains(err.Error(), "canary") {
			t.Fatalf("oversize trust file did not fail safely: %v", err)
		}
	}
}
