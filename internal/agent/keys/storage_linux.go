//go:build linux

package keys

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/zed378/zedhub/internal/agent/filelock"
	"golang.org/x/sys/unix"
)

const (
	maxKeyFileBytes = 64 << 10
	machineFile     = "machine.key"
	nodeFile        = "node.key"
	discoFile       = "disco.key"
	nextKeysFile    = "keys.next"
	commitKeysFile  = "keys.commit"
	nodeRecordSize  = 8 + 32 + 32 + 8 + 8
	discoRecordSize = 8 + 32 + 32
	stagedKeysSize  = nodeRecordSize + discoRecordSize
)

// LoadOrCreate loads the sole persisted identity or creates one in a new,
// owner-only directory. The path is explicit because SG-06 leaves deployment
// defaults and service identity naming open.
func LoadOrCreate(path string) (result *Identity, resultErr error) {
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
	return loadOrCreateLocked(dirFD)
}

func openLockedStateDirectory(path string) (int, error) {
	dirFD, err := openStateDirectory(path)
	if err != nil {
		return -1, errors.New("key storage: directory verification failed")
	}
	if err := filelock.Acquire(dirFD); err != nil {
		_ = syscall.Close(dirFD)
		return -1, errors.New("key storage: cannot serialize identity access")
	}
	if !verifyDirectoryFD(dirFD) {
		_ = syscall.Close(dirFD)
		return -1, errors.New("key storage: directory permissions or ownership invalid")
	}
	return dirFD, nil
}

func loadOrCreateLocked(dirFD int) (*Identity, error) {
	machine, machineExists, err := readKeyAt(dirFD, machineFile)
	if err != nil {
		return nil, errors.New("key storage: machine record rejected")
	}
	if !machineExists {
		_, nodeExists, err := readKeyAt(dirFD, nodeFile)
		if err != nil {
			return nil, errors.New("key storage: node record rejected")
		}
		_, discoExists, err := readKeyAt(dirFD, discoFile)
		if err != nil {
			return nil, errors.New("key storage: disco record rejected")
		}
		nextExists, err := entryExistsAt(dirFD, nextKeysFile)
		if err != nil {
			return nil, errors.New("key storage: staged key check failed")
		}
		commitExists, err := entryExistsAt(dirFD, commitKeysFile)
		if err != nil {
			return nil, errors.New("key storage: committed key check failed")
		}
		if nodeExists || discoExists || nextExists || commitExists {
			return nil, errors.New("key storage: incomplete identity; refusing replacement")
		}
		return createIdentityLocked(dirFD)
	}
	// Finish a committed rotation before reading node.key and disco.key.
	// keys.next is left alone because it is not committed yet.
	if err := finishCommitAt(dirFD, machine); err != nil {
		return nil, err
	}
	node, nodeExists, err := readKeyAt(dirFD, nodeFile)
	if err != nil {
		return nil, errors.New("key storage: node record rejected")
	}
	disco, discoExists, err := readKeyAt(dirFD, discoFile)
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

func createIdentityLocked(dirFD int) (*Identity, error) {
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
		if err := writeAtomicAt(dirFD, record.name, record.data); err != nil {
			return nil, errors.New("key storage: atomic key write failed")
		}
	}
	return identity, nil
}

func (i *Identity) records() ([]byte, []byte, []byte, error) {
	if i.privateMaterial() == nil || len(i.privateMaterial().machinePrivate) != 64 {
		return nil, nil, nil, errors.New("invalid identity")
	}
	nodeKey, err := ecdh.X25519().NewPrivateKey(i.privateMaterial().nodePrivate[:])
	if err != nil {
		return nil, nil, nil, err
	}
	discoKey, err := ecdh.X25519().NewPrivateKey(i.privateMaterial().discoPrivate[:])
	if err != nil {
		return nil, nil, nil, err
	}
	machine := append(makeHeader(roleMachine), i.privateMaterial().machinePrivate...)
	node := make([]byte, 8+32+32+8+8)
	copy(node, makeHeader(roleNode))
	copy(node[8:40], i.privateMaterial().nodePrivate[:])
	copy(node[40:72], nodeKey.PublicKey().Bytes())
	created, expires := i.createdAt.UnixNano(), i.expiresAt.UnixNano()
	if created < 0 || expires <= created {
		return nil, nil, nil, errors.New("invalid node key validity metadata")
	}
	binary.BigEndian.PutUint64(node[72:80], uint64(created))
	binary.BigEndian.PutUint64(node[80:88], uint64(expires))
	disco := make([]byte, 8+32+32)
	copy(disco, makeHeader(roleDisco))
	copy(disco[8:40], i.privateMaterial().discoPrivate[:])
	copy(disco[40:72], discoKey.PublicKey().Bytes())
	return machine, node, disco, nil
}

func openStateDirectory(path string) (int, error) {
	if path == "" {
		return -1, errors.New("empty state directory")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return -1, err
	}
	absolute = filepath.Clean(absolute)
	fd, err := syscall.Open(string(filepath.Separator), syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	parts := strings.Split(strings.TrimPrefix(absolute, string(filepath.Separator)), string(filepath.Separator))
	for index, part := range parts {
		if part == "" {
			continue
		}
		next, openErr := syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if openErr == syscall.ENOENT && index == len(parts)-1 {
			if makeErr := syscall.Mkdirat(fd, part, 0o700); makeErr != nil && makeErr != syscall.EEXIST {
				_ = syscall.Close(fd)
				return -1, makeErr
			}
			next, openErr = syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		}
		if openErr != nil {
			_ = syscall.Close(fd)
			return -1, openErr
		}
		_ = syscall.Close(fd)
		fd = next
	}
	if !verifyDirectoryFD(fd) {
		_ = syscall.Close(fd)
		return -1, errors.New("directory mode or owner mismatch")
	}
	return fd, nil
}

func verifyDirectoryFD(fd int) bool {
	var stat syscall.Stat_t
	if syscall.Fstat(fd, &stat) != nil {
		return false
	}
	uid := os.Geteuid()
	if uid < 0 || uint64(uid) > math.MaxUint32 {
		return false
	}
	return stat.Mode&syscall.S_IFMT == syscall.S_IFDIR && stat.Mode&0o7777 == 0o700 && stat.Uid == uint32(uid)
}

func readKeyAt(dirFD int, name string) (data []byte, exists bool, resultErr error) {
	// AB-20: nonblocking open allows fstat to reject FIFOs without waiting for a writer.
	fd, err := syscall.Openat(dirFD, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err == syscall.ENOENT {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	file := os.NewFile(uintptr(fd), "")
	defer func() {
		if err := file.Close(); err != nil && resultErr == nil {
			data, exists, resultErr = nil, true, errors.New("key file close failed")
		}
	}()
	var stat syscall.Stat_t
	if syscall.Fstat(fd, &stat) != nil || !validKeyFileStat(&stat) || stat.Size <= 0 || stat.Size > maxKeyFileBytes {
		return nil, true, errors.New("key file metadata invalid")
	}
	data, err = io.ReadAll(io.LimitReader(file, maxKeyFileBytes+1))
	if err != nil || len(data) > maxKeyFileBytes || int64(len(data)) != stat.Size {
		return nil, true, errors.New("key file read invalid")
	}
	return data, true, nil
}

func entryExistsAt(dirFD int, name string) (bool, error) {
	var stat unix.Stat_t
	err := unix.Fstatat(dirFD, name, &stat, unix.AT_SYMLINK_NOFOLLOW)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	return false, err
}

func validKeyFileStat(stat *syscall.Stat_t) bool {
	return validKeyFileMeta(stat.Mode, stat.Uid, uint64(stat.Nlink))
}

func validKeyFileMeta(mode, uid uint32, nlink uint64) bool {
	euid := os.Geteuid()
	if euid < 0 || uint64(euid) > math.MaxUint32 {
		return false
	}
	return mode&syscall.S_IFMT == syscall.S_IFREG && mode&0o7777 == 0o600 && uid == uint32(euid) && nlink == 1
}

func writeAtomicAt(dirFD int, target string, data []byte) error {
	return writeAtomicWithFlagsAt(dirFD, target, data, unix.RENAME_NOREPLACE)
}

// writeAtomicReplaceAt replaces target atomically and is used only to finish
// a committed key rotation.
func writeAtomicReplaceAt(dirFD int, target string, data []byte) error {
	return writeAtomicWithFlagsAt(dirFD, target, data, 0)
}

func writeAtomicWithFlagsAt(dirFD int, target string, data []byte, renameFlags uint) error {
	if len(data) == 0 || len(data) > maxKeyFileBytes {
		return errors.New("invalid key record size")
	}
	var tempName string
	fd := -1
	for attempt := 0; attempt < 5; attempt++ {
		var suffix [16]byte
		if _, err := rand.Read(suffix[:]); err != nil {
			return err
		}
		tempName = ".zedhub-key-" + hex.EncodeToString(suffix[:]) + ".tmp"
		var openErr error
		fd, openErr = syscall.Openat(dirFD, tempName, syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
		if openErr == nil {
			break
		}
		if openErr != syscall.EEXIST {
			return openErr
		}
	}
	if fd < 0 {
		return errors.New("cannot create exclusive temporary file")
	}
	removeTemp := true
	defer func() {
		if removeTemp {
			_ = syscall.Unlinkat(dirFD, tempName)
		}
	}()
	var stat syscall.Stat_t
	if syscall.Fstat(fd, &stat) != nil || !validKeyFileStat(&stat) || stat.Size != 0 {
		_ = syscall.Close(fd)
		return errors.New("temporary key file metadata invalid")
	}
	file := os.NewFile(uintptr(fd), "")
	if n, err := file.Write(data); err != nil || n != len(data) {
		_ = file.Close()
		return errors.New("temporary key file write failed")
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	// Callers choose RENAME_NOREPLACE unless finishing a committed key rotation.
	if err := unix.Renameat2(dirFD, tempName, dirFD, target, renameFlags); err != nil {
		return err
	}
	removeTemp = false
	if err := syscall.Fsync(dirFD); err != nil {
		return err
	}
	stored, exists, err := readKeyAt(dirFD, target)
	if err != nil || !exists || !bytes.Equal(stored, data) {
		return errors.New("committed key file verification failed")
	}
	return nil
}
