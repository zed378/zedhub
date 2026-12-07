package serve

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

// AB-05/AB-21: rejected host inputs return no bytes or operator-provided path.
func TestAB05_AB21_TLSFileRejectsNonRegularAndMissingInput(t *testing.T) {
	const canary = "synthetic-tls-path-canary"
	dir := filepath.Join(t.TempDir(), canary)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal("create test directory failed")
	}
	for _, path := range []string{dir, filepath.Join(dir, "missing.pem")} {
		data, err := ReadTLSFile(path)
		if !errors.Is(err, store.ErrInvalidInput) || data != nil {
			t.Fatal("invalid TLS file must be rejected without data")
		}
		if strings.Contains(err.Error(), canary) {
			t.Fatal("TLS input error leaked operator path")
		}
	}
}
