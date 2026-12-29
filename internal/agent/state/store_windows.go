//go:build windows

package state

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os"
	"sync"

	"github.com/zed378/zedhub/internal/agent/winfile"
	"golang.org/x/sys/windows/registry"
)

const (
	hmacKeyFile      = "install-state.hmac.key"
	installStateFile = "install.state"
	identityFile     = "identity.json"
	tempPrefix       = ".install-state-"
)

// FileStore keeps the installation record in the protected state folder
// (ADR-058, ADR-089, ADR-218). A write is durable when it returns.
type FileStore struct {
	mu     sync.Mutex
	dir    string
	key    HMACKey
	hasKey bool
}

// OpenFileStore verifies the state folder.
func OpenFileStore(dir string) (*FileStore, error) {
	d, err := winfile.OpenProtected(dir, true)
	if err != nil {
		return nil, errors.New("state storage: directory ownership or access list invalid")
	}
	if d.Close() != nil {
		return nil, errors.New("state storage: directory close failed")
	}
	return &FileStore{dir: dir}, nil
}

// CurrentBootID derives an ID from the counter that Windows raises at each start.
func (*FileStore) CurrentBootID() ([16]byte, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters`, registry.QUERY_VALUE)
	if err != nil {
		return [16]byte{}, errors.New("read windows boot counter")
	}
	defer func() { _ = k.Close() }()
	count, _, err := k.GetIntegerValue("BootId")
	if err != nil {
		return [16]byte{}, errors.New("read windows boot counter")
	}
	sum := sha256.Sum256(binary.BigEndian.AppendUint64([]byte("zedhub-boot-v1"), count))
	return [16]byte(sum[:16]), nil
}

func (s *FileStore) with(do func(*winfile.State) error) (result error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := winfile.OpenState(s.dir, true)
	if errors.Is(err, winfile.ErrLocked) {
		return errors.New("state storage: lock failed")
	}
	if err != nil {
		return errors.New("state storage: directory ownership or access list invalid")
	}
	defer func() {
		if d.Close() != nil && result == nil {
			result = errors.New("state storage: directory close failed")
		}
	}()
	return do(d)
}

func read(d *winfile.State, name string, limit int64) ([]byte, bool, error) {
	data, err := d.Read(name, limit)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	return data, true, err
}

func write(d *winfile.State, name string, data []byte, replace bool) error {
	if len(data) == 0 || len(data) > MaxRecordBytes {
		return errors.New("state storage: invalid record size")
	}
	if d.Write(tempPrefix, name, data, replace) != nil {
		return errors.New("state storage: write failed")
	}
	return nil
}

func (s *FileStore) newKey(d *winfile.State, replace bool) error {
	key, err := GenerateHMACKey()
	if err != nil {
		return err
	}
	raw, ok := key.bytes()
	if !ok {
		return ErrKeyCorruptOrMissing
	}
	defer clear(raw[:])
	if err := write(d, hmacKeyFile, raw[:], replace); err != nil {
		return err
	}
	s.key, s.hasKey = key, true
	return nil
}

// loadKey reads the key, or creates it when there is no record that it would
// have to match.
func (s *FileStore) loadKey(d *winfile.State, recordExists bool) error {
	raw, exists, err := read(d, hmacKeyFile, HMACKeySize)
	defer clear(raw)
	if err != nil || recordExists && !exists {
		return ErrKeyCorruptOrMissing
	}
	if !exists {
		return s.newKey(d, false)
	}
	key, err := NewHMACKey(raw)
	if err != nil {
		return err
	}
	s.key, s.hasKey = key, true
	return nil
}

func (s *FileStore) load(d *winfile.State, expected ExpectedBinding, enrolled bool) (*Record, bool, error) {
	data, exists, err := read(d, installStateFile, MaxRecordBytes)
	if err != nil {
		return nil, false, ErrCorruptRecord
	}
	if !exists && enrolled {
		return nil, false, ErrMissingStateRecord
	}
	if err := s.loadKey(d, exists); err != nil || !exists {
		return nil, false, err
	}
	rec, err := DecodeAndVerifyRecord(s.key, data, &expected)
	return rec, err == nil, err
}

// Load verifies and returns the record. An enrolled node without one is an
// error, never a fresh start with revision floor zero (ADR-089).
func (s *FileStore) Load(expected ExpectedBinding, enrolled bool) (rec *Record, exists bool, err error) {
	err = s.with(func(d *winfile.State) error {
		var err error
		rec, exists, err = s.load(d, expected, enrolled)
		return err
	})
	if err != nil {
		return nil, false, err
	}
	return rec, exists, nil
}

// Save replaces the record and refuses a lower revision floor (AB-13).
func (s *FileStore) Save(rec Record) error {
	return s.with(func(d *winfile.State) error {
		previous, exists, err := read(d, installStateFile, MaxRecordBytes)
		if err != nil {
			return ErrCorruptRecord
		}
		if !s.hasKey {
			if err := s.loadKey(d, exists); err != nil {
				return err
			}
		}
		if exists {
			old, err := DecodeAndVerifyRecord(s.key, previous, nil)
			if err != nil {
				return err
			}
			if rec.RevisionFloor < old.RevisionFloor {
				return ErrRevisionRollback
			}
		}
		return s.store(d, rec, true)
	})
}

func (s *FileStore) store(d *winfile.State, rec Record, replace bool) error {
	data, err := EncodeRecord(s.key, rec)
	if err != nil {
		return err
	}
	return write(d, installStateFile, data, replace)
}

// Initialize creates the closed record with floor zero after an enrollment and
// before the identity is stored (ADR-108). It keeps a matching record.
func (s *FileStore) Initialize(expected ExpectedBinding, enrolled bool) error {
	rec := Record{
		NetworkID: expected.NetworkID, RecipientNodeID: expected.RecipientNodeID,
		MachinePublicKey: expected.MachinePublicKey, NodePublicKey: expected.NodePublicKey,
		ControllerOrigin: expected.ControllerOrigin,
	}
	if _, _, err := validateRecordInvariants(&rec); err != nil {
		return err
	}
	return s.with(func(d *winfile.State) error {
		// Even an unreadable identity is not a fresh installation.
		found, err := d.Exists(identityFile)
		if err != nil {
			return errors.New("state storage: identity check failed")
		}
		if _, exists, err := s.load(d, expected, enrolled || found); err != nil || exists {
			return err
		}
		if rec.BootID, err = s.CurrentBootID(); err != nil {
			return err
		}
		return s.store(d, rec, false)
	})
}

// AdoptNodeKey binds the record to the new node key of the same node (ADR-208).
// Everything else must match and stays, above all the revision floor (AB-13).
func (s *FileStore) AdoptNodeKey(expected ExpectedBinding) error {
	return s.with(func(d *winfile.State) error {
		if _, _, err := s.load(d, expected, true); !errors.Is(err, ErrIdentityMismatch) {
			return err
		}
		data, exists, err := read(d, installStateFile, MaxRecordBytes)
		if err != nil || !exists {
			return ErrCorruptRecord
		}
		rec, err := DecodeAndVerifyRecord(s.key, data, nil)
		if err != nil {
			return err
		}
		previous := expected
		previous.NodePublicKey = rec.NodePublicKey
		if _, err := DecodeAndVerifyRecord(s.key, data, &previous); err != nil {
			return err
		}
		rec.NodePublicKey = expected.NodePublicKey
		return s.store(d, *rec, true)
	})
}

// Invalidate removes the record, then replaces the key, so that no earlier
// record can be used again (ADR-058).
func (s *FileStore) Invalidate() error {
	return s.with(func(d *winfile.State) error {
		if d.Remove(installStateFile) != nil {
			return errors.New("state storage: record removal failed")
		}
		return s.newKey(d, true)
	})
}

// LoadExit returns the stored choice, or nil without one. Every error means that
// there can be a choice.
func (s *FileStore) LoadExit() (choice *ExitChoice, err error) {
	err = s.with(func(d *winfile.State) error {
		data, exists, err := read(d, exitFile, maxExitBytes)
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
	return s.with(func(d *winfile.State) error { return write(d, exitFile, data, true) })
}

// ClearExit removes the stored choice.
func (s *FileStore) ClearExit() error {
	return s.with(func(d *winfile.State) error {
		if d.Remove(exitFile) != nil {
			return errors.New("state storage: exit removal failed")
		}
		return nil
	})
}
