//go:build linux || darwin

package state

import (
	"errors"

	"github.com/zed378/zedhub/internal/agent/filelock"
	"golang.org/x/sys/unix"
)

// Initialize durably creates the closed, zero-floor record after successful
// enrollment and before identity publication (ADR-108). An existing matching
// record is preserved in full. enrolled must be true when the caller has an
// enrolled identity; the on-disk identity also prevents accidental recreation.
func (s *FileStore) Initialize(expected ExpectedBinding, enrolled bool) (resultErr error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec := Record{
		NetworkID: expected.NetworkID, RecipientNodeID: expected.RecipientNodeID,
		MachinePublicKey: expected.MachinePublicKey, NodePublicKey: expected.NodePublicKey,
		ControllerOrigin: expected.ControllerOrigin,
	}
	if _, _, err := validateRecordInvariants(&rec); err != nil {
		return err
	}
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
	// ADR-108: even an unreadable or symlinked identity is not a fresh install.
	var st unix.Stat_t
	if err := unix.Fstatat(dirFD, "identity.json", &st, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		enrolled = true
	} else if !errors.Is(err, unix.ENOENT) {
		return errors.New("state storage: identity check failed")
	}
	_, exists, err := s.loadAt(dirFD, expected, enrolled)
	if err != nil {
		return err
	}
	if exists {
		// A previous attempt may have renamed the record but failed its directory
		// sync. A successful retry must establish durability before identity save.
		if err := s.fileOperations().syncDir(dirFD); err != nil {
			return errors.New("state storage: directory sync failed")
		}
		return nil
	}
	rec.BootID, err = s.CurrentBootID()
	if err != nil {
		return err
	}
	encoded, err := EncodeRecord(s.hmacKey, rec)
	if err != nil {
		return err
	}
	// ADR-108: serialize with Save and never replace an existing record.
	return s.writeAtomicAt(dirFD, installStateFile, encoded, true)
}
