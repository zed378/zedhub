package serve

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

// ADR-121, AB-05: exercise the file boundary before any downstream PEM decoder.
func FuzzTLSFileRead(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("synthetic malformed PEM\x00\xff"))
	f.Add(bytes.Repeat([]byte("x"), maxTLSFileBytes))
	f.Add(bytes.Repeat([]byte("x"), maxTLSFileBytes+1))
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > maxTLSFileBytes+1 {
			t.Skip()
		}
		path := filepath.Join(t.TempDir(), "synthetic.pem")
		if err := os.WriteFile(path, input, 0600); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			got, err := ReadTLSFile(path)
			if len(input) > maxTLSFileBytes {
				if got != nil || !errors.Is(err, store.ErrInvalidInput) {
					t.Fatal("oversized TLS file accepted")
				}
			} else if err != nil || !bytes.Equal(got, input) {
				t.Fatal("bounded TLS file did not round-trip")
			}
		}
	})
}

// AB-21: every rejected final read buffer is erased, independently of its contents.
func FuzzTLSReadFailureErasesBuffer(f *testing.F) {
	f.Add([]byte("synthetic key bytes"), true)
	f.Add([]byte{}, false)
	f.Add(bytes.Repeat([]byte("x"), maxTLSFileBytes+1), false)
	f.Fuzz(func(t *testing.T, input []byte, failed bool) {
		if len(input) > maxTLSFileBytes+1 {
			t.Skip()
		}
		buffer := bytes.Clone(input)
		var readErr error
		if failed {
			readErr = errors.New("synthetic read error")
		}
		got, err := finishTLSRead(buffer, readErr)
		if failed || len(input) > maxTLSFileBytes {
			if got != nil || !errors.Is(err, store.ErrInvalidInput) || !bytes.Equal(buffer, make([]byte, len(buffer))) {
				t.Fatal("rejected TLS read retained data or returned an unsafe result")
			}
		} else if err != nil || !bytes.Equal(got, input) {
			t.Fatal("valid final TLS read changed its contents")
		}
	})
}
