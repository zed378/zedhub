package serve

import (
	"context"
	"io"
	"path/filepath"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
)

// ADR-121, PG-36: 64 KiB per certificate/CA file is an initial value.
const maxTLSFileBytes = 64 << 10

// ADR-141, AB-05: 10 s bounds regular-file reads at startup (initial value).
const tlsFileReadTimeout = 10 * time.Second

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
	return readTLSFile(f)
}

func readTLSFile(r io.Reader) ([]byte, error) {
	deadline := time.Now().Add(tlsFileReadTimeout)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	type result struct {
		data []byte
		err  error
	}
	read := make(chan result)
	go func() {
		b, err := io.ReadAll(io.LimitReader(r, maxTLSFileBytes+1))
		// ADR-141, AB-21: regular-file I/O may finish after cancellation.
		// Keep ownership here until handoff; never strand a late send or key.
		select {
		case read <- result{b, err}:
		case <-ctx.Done():
			clear(b)
		}
	}()
	select {
	case <-ctx.Done():
		return nil, store.ErrInvalidInput
	case res := <-read:
		// AB-05: scheduling a completed read must not extend the deadline.
		if !time.Now().Before(deadline) {
			clear(res.data)
			return nil, store.ErrInvalidInput
		}
		return finishTLSRead(res.data, res.err)
	}
}

func finishTLSRead(b []byte, err error) ([]byte, error) {
	if err != nil || len(b) > maxTLSFileBytes {
		// AB-21: a rejected input may contain a private TLS key.
		clear(b)
		return nil, store.ErrInvalidInput
	}
	return b, nil
}
