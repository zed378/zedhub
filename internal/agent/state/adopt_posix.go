//go:build linux || darwin

package state

import (
	"errors"

	"github.com/zed378/zedhub/internal/agent/filelock"
	"golang.org/x/sys/unix"
)

// AdoptNodeKey binds the protected record of an enrolled node to its new node
// key (ADR-208). Everything else must match and stays, above all the revision
// floor: a key change must not open a way back to an older policy (AB-13).
func (s *FileStore) AdoptNodeKey(expected ExpectedBinding) (resultErr error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	dirFD, err := openVerifiedDir(s.dirPath)
	if err != nil {
		return err
	}
	defer func() {
		if err := unix.Close(dirFD); err != nil && resultErr == nil {
			resultErr = errors.New("state storage: directory close failed")
		}
	}()
	if err := filelock.Acquire(dirFD); err != nil {
		return errors.New("state storage: lock failed")
	}
	if _, _, err = s.loadAt(dirFD, expected, true); !errors.Is(err, ErrIdentityMismatch) {
		return err
	}
	data, exists, err := readProtectedFileAt(dirFD, installStateFile, MaxRecordBytes)
	if err != nil || !exists {
		return ErrCorruptRecord
	}
	rec, err := DecodeAndVerifyRecord(s.hmacKey, data, nil)
	if err != nil {
		return err
	}
	previous := expected
	previous.NodePublicKey = rec.NodePublicKey
	if _, err := DecodeAndVerifyRecord(s.hmacKey, data, &previous); err != nil {
		return err
	}
	rec.NodePublicKey = expected.NodePublicKey
	encoded, err := EncodeRecord(s.hmacKey, *rec)
	if err != nil {
		return err
	}
	return s.writeAtomicAt(dirFD, installStateFile, encoded, false)
}
