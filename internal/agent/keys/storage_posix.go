//go:build linux || darwin

package keys

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"

	"github.com/zed378/zedhub/internal/agent/filelock"
	"github.com/zed378/zedhub/internal/agent/posixfs"
	"golang.org/x/sys/unix"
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
		if err := unix.Close(dirFD); err != nil && resultErr == nil {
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
		_ = unix.Close(dirFD)
		return -1, errors.New("key storage: cannot serialize identity access")
	}
	if !verifyDirectoryFD(dirFD) {
		_ = unix.Close(dirFD)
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

func openStateDirectory(path string) (int, error) {
	if path == "" {
		return -1, errors.New("empty state directory")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return -1, err
	}
	absolute = filepath.Clean(absolute)
	fd, err := unix.Open(string(filepath.Separator), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	parts := strings.Split(strings.TrimPrefix(absolute, string(filepath.Separator)), string(filepath.Separator))
	for index, part := range parts {
		if part == "" {
			continue
		}
		next, openErr := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if openErr == unix.ENOENT && index == len(parts)-1 {
			if makeErr := unix.Mkdirat(fd, part, 0o700); makeErr != nil && makeErr != unix.EEXIST {
				_ = unix.Close(fd)
				return -1, makeErr
			}
			next, openErr = unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		}
		if openErr != nil {
			_ = unix.Close(fd)
			return -1, openErr
		}
		_ = unix.Close(fd)
		fd = next
	}
	if !verifyDirectoryFD(fd) {
		_ = unix.Close(fd)
		return -1, errors.New("directory mode or owner mismatch")
	}
	return fd, nil
}

func verifyDirectoryFD(fd int) bool {
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil {
		return false
	}
	uid := os.Geteuid()
	if uid < 0 || uint64(uid) > math.MaxUint32 {
		return false
	}
	return stat.Mode&unix.S_IFMT == unix.S_IFDIR && stat.Mode&0o7777 == 0o700 && stat.Uid == uint32(uid)
}

func readKeyAt(dirFD int, name string) (data []byte, exists bool, resultErr error) {
	// AB-20: nonblocking open allows fstat to reject FIFOs without waiting for a writer.
	fd, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err == unix.ENOENT {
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
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || !validKeyFileStat(&stat) || stat.Size <= 0 || stat.Size > maxKeyFileBytes {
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

func validKeyFileStat(stat *unix.Stat_t) bool {
	return validKeyFileMeta(uint32(stat.Mode), stat.Uid, uint64(stat.Nlink))
}

func validKeyFileMeta(mode, uid uint32, nlink uint64) bool {
	euid := os.Geteuid()
	if euid < 0 || uint64(euid) > math.MaxUint32 {
		return false
	}
	return mode&unix.S_IFMT == unix.S_IFREG && mode&0o7777 == 0o600 && uid == uint32(euid) && nlink == 1
}

func writeAtomicAt(dirFD int, target string, data []byte) error {
	return writeAtomicWithFlagsAt(dirFD, target, data, true)
}

// writeAtomicReplaceAt replaces target atomically and is used only to finish
// a committed key rotation.
func writeAtomicReplaceAt(dirFD int, target string, data []byte) error {
	return writeAtomicWithFlagsAt(dirFD, target, data, false)
}

func writeAtomicWithFlagsAt(dirFD int, target string, data []byte, noReplace bool) error {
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
		fd, openErr = unix.Openat(dirFD, tempName, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		if openErr == nil {
			break
		}
		if openErr != unix.EEXIST {
			return openErr
		}
	}
	if fd < 0 {
		return errors.New("cannot create exclusive temporary file")
	}
	removeTemp := true
	defer func() {
		if removeTemp {
			_ = unix.Unlinkat(dirFD, tempName, 0)
		}
	}()
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || !validKeyFileStat(&stat) || stat.Size != 0 {
		_ = unix.Close(fd)
		return errors.New("temporary key file metadata invalid")
	}
	file := os.NewFile(uintptr(fd), "")
	if n, err := file.Write(data); err != nil || n != len(data) {
		_ = file.Close()
		return errors.New("temporary key file write failed")
	}
	if err := posixfs.SyncFile(file); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	// ADR-208: replacement is permitted only when finishing a committed rotation.
	var renameErr error
	if noReplace {
		renameErr = posixfs.RenameNoReplace(dirFD, tempName, target)
	} else {
		renameErr = unix.Renameat(dirFD, tempName, dirFD, target)
	}
	if renameErr != nil {
		return renameErr
	}
	removeTemp = false
	if err := posixfs.Sync(dirFD); err != nil {
		return err
	}
	stored, exists, err := readKeyAt(dirFD, target)
	if err != nil || !exists || !bytes.Equal(stored, data) {
		return errors.New("committed key file verification failed")
	}
	return nil
}
