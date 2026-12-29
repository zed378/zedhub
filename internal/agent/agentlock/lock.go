// Package agentlock implements the process ownership required by ADR-111.
package agentlock

import (
	"errors"
	"io"
	"sync"
)

// HeldError identifies a competing process without disclosing filesystem paths
// or state contents (ADR-111, AB-21).
type HeldError struct{}

func (*HeldError) Error() string { return "agentlock: state directory already held" }

var (
	ErrHeld        = &HeldError{}
	ErrUnsafe      = errors.New("agentlock: unsafe state directory or lock file")
	ErrAcquire     = errors.New("agentlock: lock acquisition failed")
	ErrRelease     = errors.New("agentlock: lock release failed")
	ErrUnsupported = errors.New("agentlock: unsupported platform; Linux required")
)

// Lock owns one open file description. It must not be copied. Bootstrap releases
// it only after teardown and socket close, never on overlay down (ADR-111).
type Lock struct {
	mu   sync.Mutex
	file io.Closer
}

// Release is idempotent and safe for concurrent callers. It leaves agent.lock
// in place: unlinking would let another process lock a different inode while a
// waiter still references the old one (ADR-111).
func (l *Lock) Release() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	err := l.file.Close()
	// Linux close must not be retried: the descriptor may already be reused.
	l.file = nil
	if err != nil {
		return ErrRelease
	}
	return nil
}
