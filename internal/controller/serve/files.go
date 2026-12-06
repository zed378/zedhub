package serve

import (
	"io"
	"os"
	"path/filepath"

	"github.com/zed378/zedhub/internal/controller/store"
)

// ADR-121, PG-36: 64 KiB per certificate/CA file is an initial value.
const maxTLSFileBytes = 64 << 10

// ReadTLSFile bounds certificate, CA and companion key input before PEM parsing.
// AB-05/AB-21: probe one extra byte and never return file content or paths on error.
func ReadTLSFile(path string) ([]byte, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, store.ErrInvalidInput
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxTLSFileBytes+1))
	if err != nil || len(b) > maxTLSFileBytes {
		return nil, store.ErrInvalidInput
	}
	return b, nil
}
