//go:build linux

package pepper

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// ADR-076/AB-21: the bounded file decoder accepts exactly 32 bytes and never
// returns usable secret material after a size failure.
func FuzzPepperFile(f *testing.F) {
	for _, size := range []int{0, Size - 1, Size, Size + 1} {
		f.Add(bytes.Repeat([]byte{0x5a}, size))
	}
	base := f.TempDir()
	path := filepath.Join(base, "pepper.key")
	dbDir := filepath.Join(base, "db")
	uid := uint32(os.Geteuid())
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 4096 {
			return
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal("write synthetic pepper fixture")
		}
		secret, err := loadFileWithOwner(path, dbDir, uid)
		got, ok := secret.Bytes()
		if len(data) != Size {
			if !errors.Is(err, ErrInvalidFile) || ok {
				t.Fatal("wrong-size file returned usable pepper")
			}
			return
		}
		if err != nil || !ok || !bytes.Equal(got[:], data) {
			t.Fatal("exact-size pepper did not round-trip")
		}
	})
}
