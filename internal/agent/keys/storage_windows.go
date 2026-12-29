//go:build windows

package keys

import (
	"bytes"
	"errors"
	"os"

	"github.com/zed378/zedhub/internal/agent/winfile"
)

const keyTempPrefix = ".zedhub-key-"

// store is the locked state folder.
type store struct{ *winfile.State }

func openStore(path string) (*store, error) {
	s, err := winfile.OpenState(path, true)
	if errors.Is(err, winfile.ErrLocked) {
		return nil, errors.New("key storage: cannot serialize identity access")
	}
	if err != nil {
		return nil, errors.New("key storage: directory permissions or ownership invalid")
	}
	return &store{s}, nil
}

func (s *store) close(result *error) {
	if err := s.Close(); err != nil && *result == nil {
		*result = errors.New("key storage: directory close failed")
	}
}

func (s *store) read(name string) (data []byte, exists bool, err error) {
	data, err = s.Read(name, maxKeyFileBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	return data, true, err
}

// LoadOrCreate loads the persisted identity or creates one. A folder with a part
// of an identity is refused, never completed (ADR-038, ADR-218).
func LoadOrCreate(path string) (result *Identity, resultErr error) {
	s, err := openStore(path)
	if err != nil {
		return nil, err
	}
	defer s.close(&resultErr)
	machine, exists, err := s.read(machineFile)
	if err != nil {
		return nil, errors.New("key storage: machine record rejected")
	}
	if !exists {
		for _, name := range []string{nodeFile, discoFile, nextKeysFile, commitKeysFile} {
			if found, err := s.Exists(name); err != nil || found {
				return nil, errors.New("key storage: incomplete identity; refusing replacement")
			}
		}
		return s.create()
	}
	// Finish a committed rotation before reading node.key and disco.key.
	commit, committed, err := s.read(commitKeysFile)
	if err != nil {
		return nil, errors.New("key storage: committed key record rejected")
	}
	if committed {
		if err := s.finish(machine, commit); err != nil {
			return nil, err
		}
	}
	return s.current(machine)
}

func (s *store) create() (*Identity, error) {
	identity, err := Generate()
	if err != nil {
		return nil, err
	}
	machine, node, disco, err := identity.records()
	if err != nil {
		return nil, errors.New("key storage: identity encoding failed")
	}
	for _, record := range []struct {
		name string
		data []byte
	}{{machineFile, machine}, {nodeFile, node}, {discoFile, disco}} {
		if s.Write(keyTempPrefix, record.name, record.data, false) != nil {
			return nil, errors.New("key storage: atomic key write failed")
		}
	}
	return identity, nil
}

func (s *store) current(machine []byte) (*Identity, error) {
	node, nodeExists, err := s.read(nodeFile)
	if err != nil {
		return nil, errors.New("key storage: node record rejected")
	}
	disco, discoExists, err := s.read(discoFile)
	if err != nil {
		return nil, errors.New("key storage: disco record rejected")
	}
	if !nodeExists || !discoExists {
		return nil, errors.New("key storage: incomplete identity; refusing replacement")
	}
	identity, err := identityFromRecords(machine, node, disco)
	if err != nil {
		return nil, errors.New("key storage: key record validation failed")
	}
	return identity, nil
}

// finish keeps keys.commit until node.key and disco.key hold its records.
func (s *store) finish(machine, commit []byte) error {
	if _, err := parseStagedRecords(machine, commit); err != nil {
		return errors.New("key storage: committed key record invalid")
	}
	for _, record := range []struct {
		name string
		data []byte
	}{{nodeFile, commit[:nodeRecordSize]}, {discoFile, commit[nodeRecordSize:]}} {
		existing, exists, err := s.read(record.name)
		if err != nil {
			return errors.New("key storage: existing key record rejected")
		}
		if exists && bytes.Equal(existing, record.data) {
			continue
		}
		if s.Write(keyTempPrefix, record.name, record.data, true) != nil {
			return errors.New("key storage: key replacement failed")
		}
	}
	if s.Remove(commitKeysFile) != nil {
		return errors.New("key storage: commit marker removal failed")
	}
	return nil
}

// StageNext persists new node and disco keys in keys.next and keeps the machine
// key (ADR-208). Existing staged keys are returned unchanged, so that a retry
// offers the same public keys.
func (i *Identity) StageNext(path string) (result *Identity, resultErr error) {
	expected, _, _, err := i.records()
	if err != nil {
		return nil, errors.New("key storage: invalid identity")
	}
	s, err := openStore(path)
	if err != nil {
		return nil, err
	}
	defer s.close(&resultErr)
	machine, exists, err := s.read(machineFile)
	if err != nil {
		return nil, errors.New("key storage: machine record rejected")
	}
	if !exists || !equalBytes(machine, expected) {
		return nil, errors.New("key storage: machine identity mismatch")
	}
	if pending, err := s.Exists(commitKeysFile); err != nil || pending {
		return nil, errors.New("key storage: previous key commit pending")
	}
	staged, exists, err := s.read(nextKeysFile)
	if err != nil {
		return nil, errors.New("key storage: staged key record rejected")
	}
	if exists {
		next, err := parseStagedRecords(machine, staged)
		if err != nil {
			return nil, errors.New("key storage: staged key record invalid")
		}
		return next, nil
	}
	next, err := generateNextIdentity(i)
	if err != nil {
		return nil, err
	}
	_, node, disco, err := next.records()
	if err != nil {
		return nil, errors.New("key storage: staged identity encoding failed")
	}
	if s.Write(keyTempPrefix, nextKeysFile, append(node, disco...), false) != nil {
		return nil, errors.New("key storage: atomic staged key write failed")
	}
	return next, nil
}

// CommitNext turns the staged keys into the current ones, if they have the given
// node key. Repeating it after a success is not an error.
func CommitNext(path string, nodePublic [32]byte) (resultErr error) {
	s, err := openStore(path)
	if err != nil {
		return err
	}
	defer s.close(&resultErr)
	machine, exists, err := s.read(machineFile)
	if err != nil {
		return errors.New("key storage: machine record rejected")
	}
	if !exists {
		return errors.New("key storage: incomplete identity; refusing commit")
	}
	data, committed, err := s.read(commitKeysFile)
	if err != nil {
		return errors.New("key storage: committed key record rejected")
	}
	if !committed {
		var staged bool
		if data, staged, err = s.read(nextKeysFile); err != nil {
			return errors.New("key storage: staged key record rejected")
		}
		if !staged {
			current, err := s.current(machine)
			if err != nil {
				return err
			}
			if !equalBytes(current.public.Node[:], nodePublic[:]) {
				return errors.New("key storage: staged keys missing")
			}
			return nil
		}
	}
	next, err := parseStagedRecords(machine, data)
	if err != nil {
		return errors.New("key storage: staged key record invalid")
	}
	if !equalBytes(next.public.Node[:], nodePublic[:]) {
		return errors.New("key storage: staged node key mismatch")
	}
	if !committed && s.Rename(nextKeysFile, commitKeysFile) != nil {
		return errors.New("key storage: commit marker creation failed")
	}
	return s.finish(machine, data)
}

// DiscardNext removes staged keys that were not committed.
func DiscardNext(path string) (resultErr error) {
	s, err := openStore(path)
	if err != nil {
		return err
	}
	defer s.close(&resultErr)
	if s.Remove(nextKeysFile) != nil {
		return errors.New("key storage: staged key removal failed")
	}
	return nil
}

// NextStaged reports whether a key pair waits for the controller.
func NextStaged(path string) (staged bool, resultErr error) {
	s, err := openStore(path)
	if err != nil {
		return false, err
	}
	defer s.close(&resultErr)
	if staged, err = s.Exists(nextKeysFile); err != nil {
		return false, errors.New("key storage: staged key check failed")
	}
	return staged, nil
}
