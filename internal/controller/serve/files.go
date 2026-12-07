package serve

import (
	"io"
	"path/filepath"

	"github.com/zed378/zedhub/internal/controller/store"
)

// ADR-121, PG-36: 64 KiB per certificate/CA file is an initial value.
const maxTLSFileBytes = 64 << 10

// ReadTLSFile bounds certificate, CA and companion key input before PEM parsing.
// AB-05/AB-21: probe one extra byte and never return file content or paths on error.
func ReadTLSFile(path string) ([]byte, error) {
	f, err := openTLSFile(filepath.Clean(path))
	if err != nil {
		return nil, store.ErrInvalidInput
	}
	defer func() { _ = f.Close() }()
	// AB-05: a byte ceiling cannot bound reads from special files.
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, store.ErrInvalidInput
	}
	b, err := io.ReadAll(io.LimitReader(f, maxTLSFileBytes+1))
	return finishTLSRead(b, err)
}

func finishTLSRead(b []byte, err error) ([]byte, error) {
	if err != nil || len(b) > maxTLSFileBytes {
		// AB-21: a rejected input may contain a private TLS key.
		clear(b)
		return nil, store.ErrInvalidInput
	}
	return b, nil
}
