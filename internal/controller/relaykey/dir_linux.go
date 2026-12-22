//go:build linux

package relaykey

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Dir manages relay-token signing key seed files in a root-owned 0700 directory
// located outside the SQLite database directory (P2-04 section 14.1, ADR-076).
type Dir struct {
	path        string
	dbDir       string
	expectedUID uint32
}

// Open verifies path is a root-owned 0700 directory outside dbDir with no
// symlinks anywhere in the path (P2-04 section 14.1, ADR-076).
// Every subsequent operation re-opens and re-verifies the directory descriptor.
func Open(path, dbDir string) (*Dir, error) {
	if os.Geteuid() != 0 {
		return nil, ErrInvalidDir
	}
	return openWithOwner(path, dbDir, 0)
}

func openWithOwner(path, dbDir string, expectedUID uint32) (*Dir, error) {
	absPath, absDBDir, err := validateDirConfig(path, dbDir)
	if err != nil {
		return nil, err
	}
	dirFD, err := openDirFD(absPath, absDBDir, expectedUID)
	if err != nil {
		return nil, err
	}
	_ = syscall.Close(dirFD)
	return &Dir{
		path:        absPath,
		dbDir:       absDBDir,
		expectedUID: expectedUID,
	}, nil
}

// Generate creates a new Ed25519 signing key with crypto/rand, writes its
// 32-byte seed to an exclusive 0600 temporary file in the same directory,
// fsyncs file and directory, and publishes it without replacing an existing file.
func (d *Dir) Generate() (Key, [KeyIDSize]byte, error) {
	if d == nil {
		return Key{}, [KeyIDSize]byte{}, ErrInvalidConfig
	}
	var seed [SeedSize]byte
	defer clear(seed[:])
	if _, err := rand.Read(seed[:]); err != nil {
		return Key{}, [KeyIDSize]byte{}, ErrIO
	}
	return d.generateWithSeed(seed, nil)
}

func (d *Dir) generateWithSeed(seed [SeedSize]byte, beforePublish func(dirFD int, tmpName string) error) (Key, [KeyIDSize]byte, error) {
	defer clear(seed[:])
	dirFD, err := openDirFD(d.path, d.dbDir, d.expectedUID)
	if err != nil {
		return Key{}, [KeyIDSize]byte{}, err
	}
	defer func() { _ = syscall.Close(dirFD) }()

	key := FromSeed(seed)
	keyID, ok := key.KeyID()
	if !ok || keyID == ([KeyIDSize]byte{}) {
		key.Zero()
		return Key{}, [KeyIDSize]byte{}, ErrInvalidKey
	}

	tmpName, err := tempFileName()
	if err != nil {
		key.Zero()
		return Key{}, [KeyIDSize]byte{}, err
	}

	tmpFD, err := syscall.Openat(dirFD, tmpName, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		key.Zero()
		return Key{}, [KeyIDSize]byte{}, ErrIO
	}
	tmpFile := os.NewFile(uintptr(tmpFD), "relaykey-tmp")

	var st syscall.Stat_t
	if err := syscall.Fstat(tmpFD, &st); err != nil ||
		st.Mode&syscall.S_IFMT != syscall.S_IFREG ||
		st.Nlink != 1 ||
		st.Uid != d.expectedUID ||
		st.Mode&0o7777 != 0o600 {
		_ = tmpFile.Close()
		_ = unix.Unlinkat(dirFD, tmpName, 0)
		key.Zero()
		return Key{}, [KeyIDSize]byte{}, ErrInvalidFile
	}

	if n, err := tmpFile.Write(seed[:]); err != nil || n != SeedSize {
		_ = tmpFile.Close()
		_ = unix.Unlinkat(dirFD, tmpName, 0)
		key.Zero()
		return Key{}, [KeyIDSize]byte{}, ErrIO
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		_ = unix.Unlinkat(dirFD, tmpName, 0)
		key.Zero()
		return Key{}, [KeyIDSize]byte{}, ErrIO
	}
	if err := tmpFile.Close(); err != nil {
		_ = unix.Unlinkat(dirFD, tmpName, 0)
		key.Zero()
		return Key{}, [KeyIDSize]byte{}, ErrIO
	}

	if beforePublish != nil {
		// Leave the temp file intact when simulating an interrupted write before publish.
		if err := beforePublish(dirFD, tmpName); err != nil {
			key.Zero()
			return Key{}, [KeyIDSize]byte{}, ErrIO
		}
	}

	finalName := FileName(keyID)
	// linkat fails atomically with EEXIST rather than replacing an existing file.
	if err := unix.Linkat(dirFD, tmpName, dirFD, finalName, 0); err != nil {
		_ = unix.Unlinkat(dirFD, tmpName, 0)
		key.Zero()
		if errors.Is(err, syscall.EEXIST) {
			return Key{}, [KeyIDSize]byte{}, ErrKeyExists
		}
		return Key{}, [KeyIDSize]byte{}, ErrIO
	}
	if err := unix.Unlinkat(dirFD, tmpName, 0); err != nil {
		key.Zero()
		return Key{}, [KeyIDSize]byte{}, ErrIO
	}
	if err := syscall.Fsync(dirFD); err != nil {
		key.Zero()
		return Key{}, [KeyIDSize]byte{}, ErrIO
	}
	return key, keyID, nil
}

// Load opens the seed file for id without following symlinks, checks the opened
// descriptor (type, link count, owner, mode, exact size), performs a bounded read,
// and refuses when the derived key_id differs from id.
func (d *Dir) Load(id [KeyIDSize]byte) (Key, error) {
	if d == nil {
		return Key{}, ErrInvalidConfig
	}
	if id == ([KeyIDSize]byte{}) {
		return Key{}, ErrInvalidName
	}
	dirFD, err := openDirFD(d.path, d.dbDir, d.expectedUID)
	if err != nil {
		return Key{}, err
	}
	defer func() { _ = syscall.Close(dirFD) }()

	// O_NOFOLLOW|O_NONBLOCK ensures symlinks and FIFOs fail closed without blocking.
	fd, err := syscall.Openat(dirFD, FileName(id), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return Key{}, ErrNotFound
		}
		return Key{}, ErrInvalidFile
	}
	file := os.NewFile(uintptr(fd), "relaykey")
	defer func() { _ = file.Close() }()

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return Key{}, ErrInvalidFile
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
		return Key{}, ErrInvalidFile
	}
	if st.Uid != d.expectedUID || st.Mode&0o7777 != 0o600 {
		return Key{}, ErrInvalidFile
	}
	if st.Size != SeedSize {
		return Key{}, ErrInvalidFile
	}

	var buf [SeedSize + 1]byte
	defer clear(buf[:])
	n, err := io.ReadFull(io.LimitReader(file, SeedSize+1), buf[:])
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return Key{}, ErrInvalidFile
	}
	if n != SeedSize {
		return Key{}, ErrInvalidFile
	}

	var seed [SeedSize]byte
	defer clear(seed[:])
	copy(seed[:], buf[:SeedSize])

	key := FromSeed(seed)
	derivedID, ok := key.KeyID()
	if !ok || derivedID != id {
		key.Zero()
		return Key{}, ErrKeyIDMismatch
	}
	return key, nil
}

// Remove deletes the seed file for id and syncs the directory.
// A missing file is not an error.
func (d *Dir) Remove(id [KeyIDSize]byte) error {
	if d == nil {
		return ErrInvalidConfig
	}
	if id == ([KeyIDSize]byte{}) {
		return ErrInvalidName
	}
	dirFD, err := openDirFD(d.path, d.dbDir, d.expectedUID)
	if err != nil {
		return err
	}
	defer func() { _ = syscall.Close(dirFD) }()

	if err := unix.Unlinkat(dirFD, FileName(id), 0); err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil
		}
		return ErrInvalidFile
	}
	if err := syscall.Fsync(dirFD); err != nil {
		return ErrIO
	}
	return nil
}

// List returns sorted key_ids matching the strict seed filename format.
// Unexpected entries (including leftover temporary files) are ignored and counted.
func (d *Dir) List() (ids [][KeyIDSize]byte, unexpected int, err error) {
	if d == nil {
		return nil, 0, ErrInvalidConfig
	}
	dirFD, err := openDirFD(d.path, d.dbDir, d.expectedUID)
	if err != nil {
		return nil, 0, err
	}
	// Ownership of dirFD transfers to dirFile.
	dirFile := os.NewFile(uintptr(dirFD), "relaykey-dir")
	defer func() { _ = dirFile.Close() }()

	remaining := MaxDirEntries + 1
	for remaining > 0 {
		entries, readErr := dirFile.ReadDir(remaining)
		for _, e := range entries {
			if id, ok := ParseFileName(e.Name()); ok {
				ids = append(ids, id)
			} else {
				unexpected++
			}
		}
		remaining -= len(entries)
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return nil, 0, ErrInvalidDir
		}
	}
	if remaining == 0 {
		return nil, 0, ErrInvalidDir
	}

	sort.Slice(ids, func(i, j int) bool {
		return bytes.Compare(ids[i][:], ids[j][:]) < 0
	})
	return ids, unexpected, nil
}

func openDirFD(dirPath, dbDir string, expectedUID uint32) (int, error) {
	if resolvedDBDir, err := filepath.EvalSymlinks(dbDir); err == nil {
		if isInsideDir(dirPath, resolvedDBDir) || isInsideDir(resolvedDBDir, dirPath) {
			return -1, ErrInvalidConfig
		}
	}

	fd, err := syscall.Open(string(filepath.Separator), syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, ErrInvalidDir
	}
	parts := strings.Split(strings.TrimPrefix(dirPath, string(filepath.Separator)), string(filepath.Separator))
	for _, part := range parts {
		if part == "" {
			continue
		}
		next, openErr := syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if openErr != nil {
			_ = syscall.Close(fd)
			return -1, ErrInvalidDir
		}
		_ = syscall.Close(fd)
		fd = next
	}

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		_ = syscall.Close(fd)
		return -1, ErrInvalidDir
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR || st.Uid != expectedUID || st.Mode&0o7777 != 0o700 {
		_ = syscall.Close(fd)
		return -1, ErrInvalidDir
	}
	return fd, nil
}

func tempFileName() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", ErrIO
	}
	return ".tmp-" + hex.EncodeToString(b[:]) + ".tmp", nil
}
