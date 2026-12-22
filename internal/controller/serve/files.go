package serve

import (
	"errors"
	"io"
	"path/filepath"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
)

// ADR-121, PG-36: 64 KiB per certificate/CA file is an initial value.
const maxTLSFileBytes = 64 << 10

// ADR-141 initial value; change only by a later ADR after measurement.
const tlsFileReadTimeout = 10 * time.Second

// ReadTLSFile bounds certificate, CA and companion key input before PEM parsing.
// AB-05/AB-21: probe one extra byte and never return file content or paths on error.
func ReadTLSFile(path string) ([]byte, error) {
	f, err := openTLSFile(filepath.Clean(path))
	if err != nil {
		return nil, store.ErrInvalidInput
	}
	// AB-05: a byte ceiling cannot bound reads from special files.
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, store.ErrInvalidInput
	}
	return readTLSFileWithin(f, tlsFileReadTimeout)
}

// readTLSFileWithin owns and closes f. ADR-141: the read runs in a goroutine
// and the caller fails closed at the deadline without waiting for it; closing
// f releases the read, and the goroutine clears whatever it read.
func readTLSFileWithin(f io.ReadCloser, timeout time.Duration) ([]byte, error) {
	type result struct {
		b   []byte
		err error
	}
	done := make(chan result)
	abandoned := make(chan struct{})
	closeFile := sync.OnceFunc(func() { _ = f.Close() })
	go func() {
		// AB-21: one allocation, because a growing buffer leaves copies of a
		// private key that nobody clears.
		b := make([]byte, maxTLSFileBytes+1)
		n, err := io.ReadFull(f, b)
		b = b[:n]
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			err = nil
		}
		closeFile()
		select {
		case done <- result{b, err}:
		case <-abandoned:
			// AB-21: late content may contain a private TLS key.
			clear(b)
		}
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case r := <-done:
		return finishTLSRead(r.b, r.err)
	case <-timer.C:
		close(abandoned)
		go closeFile()
		return nil, store.ErrInvalidInput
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
