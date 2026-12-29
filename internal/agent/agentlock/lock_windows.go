//go:build windows

package agentlock

import (
	"errors"
	"io"

	"github.com/zed378/zedhub/internal/agent/winfile"
)

const lockName = "agent.lock"

type owned struct {
	lock *winfile.Lock
	dir  *winfile.Dir
}

func (o owned) Close() error { return errors.Join(o.lock.Close(), o.dir.Close()) }

var _ io.Closer = owned{}

// Acquire makes this process the only agent of the state folder (ADR-111). It
// also keeps the folder open, so that nobody can replace it while the agent runs.
func Acquire(stateDir string) (*Lock, error) {
	dir, err := winfile.OpenProtected(stateDir, true)
	if err != nil {
		return nil, ErrUnsafe
	}
	lock, err := dir.Lock(lockName, false)
	if err == nil {
		return &Lock{file: owned{lock, dir}}, nil
	}
	_ = dir.Close()
	switch {
	case errors.Is(err, winfile.ErrLocked):
		return nil, ErrHeld
	case errors.Is(err, winfile.ErrUnsafe):
		return nil, ErrUnsafe
	}
	return nil, ErrAcquire
}
