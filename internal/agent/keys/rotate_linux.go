//go:build linux

package keys

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// StageNext persists new node and disco keys in keys.next while keeping the
// machine key unchanged (ADR-038, ADR-205). If a valid keys.next already
// exists, it is returned unchanged so retries after a crash offer the same
// public keys.
func (i *Identity) StageNext(path string) (result *Identity, resultErr error) {
	if i.privateMaterial() == nil || len(i.privateMaterial().machinePrivate) != ed25519.PrivateKeySize {
		return nil, errors.New("key storage: invalid identity")
	}
	dirFD, err := openLockedStateDirectory(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		// ADR-038: closing the only directory descriptor also releases flock.
		// Do not retry close: Linux may already have reused the descriptor.
		if err := syscall.Close(dirFD); err != nil && resultErr == nil {
			result, resultErr = nil, errors.New("key storage: directory close failed")
		}
	}()

	machine, machineExists, err := readKeyAt(dirFD, machineFile)
	if err != nil {
		return nil, errors.New("key storage: machine record rejected")
	}
	if !machineExists {
		return nil, errors.New("key storage: incomplete identity; refusing stage")
	}
	expectedMachine := append(makeHeader(roleMachine), i.privateMaterial().machinePrivate...)
	if !equalBytes(machine, expectedMachine) {
		return nil, errors.New("key storage: machine identity mismatch")
	}
	commitExists, err := entryExistsAt(dirFD, commitKeysFile)
	if err != nil {
		return nil, errors.New("key storage: commit marker check failed")
	}
	if commitExists {
		return nil, errors.New("key storage: previous key commit pending")
	}

	nextData, nextExists, err := readKeyAt(dirFD, nextKeysFile)
	if err != nil {
		return nil, errors.New("key storage: staged key record rejected")
	}
	if nextExists {
		next, err := parseStagedRecords(machine, nextData)
		if err != nil {
			return nil, errors.New("key storage: staged key record invalid")
		}
		return next, nil
	}

	next, err := generateNextIdentity(i)
	if err != nil {
		return nil, err
	}
	_, nodeRecord, discoRecord, err := next.records()
	if err != nil {
		return nil, errors.New("key storage: staged identity encoding failed")
	}
	staged := make([]byte, 0, stagedKeysSize)
	staged = append(staged, nodeRecord...)
	staged = append(staged, discoRecord...)
	if len(staged) != stagedKeysSize {
		return nil, errors.New("key storage: staged key record size mismatch")
	}
	if err := writeAtomicAt(dirFD, nextKeysFile, staged); err != nil {
		return nil, errors.New("key storage: atomic staged key write failed")
	}
	return next, nil
}

// CommitNext promotes keys.next to keys.commit with RENAME_NOREPLACE and
// finishes replacing node.key and disco.key (ADR-038, ADR-205). It verifies
// that the staged node public key equals nodePublic before changing disk.
// Repeating CommitNext after success returns nil when node.key already holds
// nodePublic.
func CommitNext(path string, nodePublic [32]byte) (resultErr error) {
	dirFD, err := openLockedStateDirectory(path)
	if err != nil {
		return err
	}
	defer func() {
		// ADR-038: closing the only directory descriptor also releases flock.
		// Do not retry close: Linux may already have reused the descriptor.
		if err := syscall.Close(dirFD); err != nil && resultErr == nil {
			resultErr = errors.New("key storage: directory close failed")
		}
	}()

	machine, machineExists, err := readKeyAt(dirFD, machineFile)
	if err != nil {
		return errors.New("key storage: machine record rejected")
	}
	if !machineExists {
		return errors.New("key storage: incomplete identity; refusing commit")
	}

	commitData, commitExists, err := readKeyAt(dirFD, commitKeysFile)
	if err != nil {
		return errors.New("key storage: committed key record rejected")
	}
	if commitExists {
		commitIdentity, err := parseStagedRecords(machine, commitData)
		if err != nil {
			return errors.New("key storage: committed key record invalid")
		}
		if !equalBytes(commitIdentity.public.Node[:], nodePublic[:]) {
			return errors.New("key storage: committed node key mismatch")
		}
		return finishCommitFromRecords(dirFD, commitData[:nodeRecordSize], commitData[nodeRecordSize:])
	}

	nextData, nextExists, err := readKeyAt(dirFD, nextKeysFile)
	if err != nil {
		return errors.New("key storage: staged key record rejected")
	}
	if !nextExists {
		node, nodeExists, err := readKeyAt(dirFD, nodeFile)
		if err != nil {
			return errors.New("key storage: node record rejected")
		}
		disco, discoExists, err := readKeyAt(dirFD, discoFile)
		if err != nil {
			return errors.New("key storage: disco record rejected")
		}
		if !nodeExists || !discoExists {
			return errors.New("key storage: incomplete identity; refusing commit")
		}
		current, err := identityFromRecords(machine, node, disco)
		if err != nil {
			return errors.New("key storage: key record validation failed")
		}
		if equalBytes(current.public.Node[:], nodePublic[:]) {
			return nil
		}
		return errors.New("key storage: staged keys missing")
	}

	nextIdentity, err := parseStagedRecords(machine, nextData)
	if err != nil {
		return errors.New("key storage: staged key record invalid")
	}
	if !equalBytes(nextIdentity.public.Node[:], nodePublic[:]) {
		return errors.New("key storage: staged node key mismatch")
	}
	if err := unix.Renameat2(dirFD, nextKeysFile, dirFD, commitKeysFile, unix.RENAME_NOREPLACE); err != nil {
		return errors.New("key storage: commit marker creation failed")
	}
	if err := syscall.Fsync(dirFD); err != nil {
		return errors.New("key storage: directory sync failed")
	}
	return finishCommitFromRecords(dirFD, nextData[:nodeRecordSize], nextData[nodeRecordSize:])
}

// DiscardNext removes an uncommitted keys.next file. It never touches
// keys.commit, node.key, or disco.key. A missing keys.next is not an error.
func DiscardNext(path string) (resultErr error) {
	dirFD, err := openLockedStateDirectory(path)
	if err != nil {
		return err
	}
	defer func() {
		// ADR-038: closing the only directory descriptor also releases flock.
		// Do not retry close: Linux may already have reused the descriptor.
		if err := syscall.Close(dirFD); err != nil && resultErr == nil {
			resultErr = errors.New("key storage: directory close failed")
		}
	}()

	var stat unix.Stat_t
	if err := unix.Fstatat(dirFD, nextKeysFile, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return errors.New("key storage: staged key check failed")
	}
	if !validKeyFileMeta(stat.Mode, stat.Uid, uint64(stat.Nlink)) {
		return errors.New("key storage: staged key metadata invalid")
	}
	if err := syscall.Unlinkat(dirFD, nextKeysFile); err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil
		}
		return errors.New("key storage: staged key removal failed")
	}
	if err := syscall.Fsync(dirFD); err != nil {
		return errors.New("key storage: directory sync failed")
	}
	return nil
}

// NextStaged reports whether a key pair waits for the controller.
func NextStaged(path string) (staged bool, resultErr error) {
	dirFD, err := openLockedStateDirectory(path)
	if err != nil {
		return false, err
	}
	defer func() {
		if err := syscall.Close(dirFD); err != nil && resultErr == nil {
			resultErr = errors.New("key storage: directory close failed")
		}
	}()
	if staged, err = entryExistsAt(dirFD, nextKeysFile); err != nil {
		return false, errors.New("key storage: staged key check failed")
	}
	return staged, nil
}

func generateNextIdentity(current *Identity) (*Identity, error) {
	nodePrivate, nodePublic, err := generateX25519()
	if err != nil {
		return nil, errors.New("key storage: generate node identity failed")
	}
	discoPrivate, discoPublic, err := generateX25519()
	if err != nil {
		return nil, errors.New("key storage: generate disco identity failed")
	}
	now := time.Now().UTC()
	machinePrivate := append(ed25519.PrivateKey(nil), current.privateMaterial().machinePrivate...)
	material := &identityMaterial{
		machinePrivate: machinePrivate,
		nodePrivate:    nodePrivate,
		discoPrivate:   discoPrivate,
	}
	next := &Identity{
		material:  &material,
		createdAt: now,
		expiresAt: now.Add(nodeKeyLifetime),
	}
	copy(next.public.Machine[:], machinePrivate[ed25519.SeedSize:])
	next.public.Node = nodePublic
	next.public.Disco = discoPublic
	return next, nil
}

func parseStagedRecords(machineRecord, data []byte) (*Identity, error) {
	if len(data) != stagedKeysSize {
		return nil, errors.New("invalid staged key record size")
	}
	return identityFromRecords(machineRecord, data[:nodeRecordSize], data[nodeRecordSize:])
}

func finishCommitAt(dirFD int, machineRecord []byte) error {
	data, exists, err := readKeyAt(dirFD, commitKeysFile)
	if err != nil {
		return errors.New("key storage: committed key record rejected")
	}
	if !exists {
		return nil
	}
	if _, err := parseStagedRecords(machineRecord, data); err != nil {
		return errors.New("key storage: committed key record invalid")
	}
	return finishCommitFromRecords(dirFD, data[:nodeRecordSize], data[nodeRecordSize:])
}

// finishCommitFromRecords keeps keys.commit until both node.key and disco.key
// hold the committed records and the directory sync completes.
func finishCommitFromRecords(dirFD int, nodeRecord, discoRecord []byte) error {
	for _, record := range []struct {
		name string
		data []byte
	}{{nodeFile, nodeRecord}, {discoFile, discoRecord}} {
		existing, exists, err := readKeyAt(dirFD, record.name)
		if err != nil {
			return errors.New("key storage: existing key record rejected")
		}
		if exists && bytes.Equal(existing, record.data) {
			continue
		}
		if err := writeAtomicReplaceAt(dirFD, record.name, record.data); err != nil {
			return errors.New("key storage: key replacement failed")
		}
	}
	if err := syscall.Fsync(dirFD); err != nil {
		return errors.New("key storage: directory sync failed")
	}
	if err := syscall.Unlinkat(dirFD, commitKeysFile); err != nil {
		return errors.New("key storage: commit marker removal failed")
	}
	if err := syscall.Fsync(dirFD); err != nil {
		return errors.New("key storage: directory sync failed")
	}
	return nil
}
