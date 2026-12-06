package serve

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

// AB-05: enforce ADR-121 before a certificate parser consumes host input.
func TestAB05_TLSFileLimit(t *testing.T) {
	for _, size := range []int{65536, 65537} {
		path := filepath.Join(t.TempDir(), "cert.pem")
		input := bytes.Repeat([]byte("x"), size)
		if err := os.WriteFile(path, input, 0600); err != nil {
			t.Fatal(err)
		}
		got, err := ReadTLSFile(path)
		if size == 65536 {
			if err != nil || !bytes.Equal(got, input) {
				t.Fatalf("exact limit refused: %v", err)
			}
		} else if !errors.Is(err, store.ErrInvalidInput) || got != nil {
			t.Fatalf("oversize file not refused: bytes=%d err=%v", len(got), err)
		}
	}
}
