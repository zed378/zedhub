//go:build linux || darwin

package state

import (
	"errors"

	"github.com/zed378/zedhub/internal/agent/filelock"
	"golang.org/x/sys/unix"
)

func (s *FileStore) withDir(f func(dirFD int) error) (resultErr error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dirFD, err := openVerifiedDir(s.dirPath)
	if err != nil {
		return err
	}
	defer func() {
		if unix.Close(dirFD) != nil && resultErr == nil {
			resultErr = errors.New("state storage: directory close failed")
		}
	}()
	if filelock.Acquire(dirFD) != nil {
		return errors.New("state storage: lock failed")
	}
	return f(dirFD)
}

// LoadExit returns the stored choice, or nil without one. Every error means that
// there can be a choice.
func (s *FileStore) LoadExit() (choice *ExitChoice, err error) {
	err = s.withDir(func(dirFD int) error {
		data, exists, err := readProtectedFileAt(dirFD, exitFile, maxExitBytes)
		if err != nil {
			return ErrExitCorrupt
		}
		if exists {
			choice, err = decodeExit(data)
		}
		return err
	})
	return choice, err
}

// SaveExit replaces the stored choice.
func (s *FileStore) SaveExit(c ExitChoice) error {
	data, err := encodeExit(c)
	if err != nil {
		return err
	}
	return s.withDir(func(dirFD int) error { return s.writeAtomicAt(dirFD, exitFile, data, false) })
}

// ClearExit removes the stored choice, also a corrupt one.
func (s *FileStore) ClearExit() error {
	return s.withDir(func(dirFD int) error {
		if err := unlinkIfOwnedRegular(dirFD, exitFile); err != nil {
			return err
		}
		if s.fileOperations().syncDir(dirFD) != nil {
			return errors.New("state storage: directory sync failed")
		}
		return nil
	})
}
