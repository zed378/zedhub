//go:build linux || darwin

package state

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
	"sync"

	"github.com/zed378/zedhub/internal/agent/filelock"
	"github.com/zed378/zedhub/internal/agent/posixfs"
	"golang.org/x/sys/unix"
)

const (
	hmacKeyFile      = "install-state.hmac.key"
	installStateFile = "install.state"
)

// FileStore implements ADR-058/ADR-089 protected atomic state storage.
type FileStore struct {
	mu       sync.Mutex
	dirPath  string
	bootPath string
	hmacKey  HMACKey
	hasKey   bool
	ops      *fileOperations
}

// fileOperations permits per-store persistence fault injection without global
// syscall replacement or changes to the exported ADR-089 storage API.
type fileOperations struct {
	write     func(*os.File, []byte) (int, error)
	syncFile  func(*os.File) error
	closeFile func(*os.File) error
	rename    func(int, string, string, bool) error
	syncDir   func(int) error
}

func defaultFileOperations() fileOperations {
	return fileOperations{
		write:     (*os.File).Write,
		syncFile:  posixfs.SyncFile,
		closeFile: (*os.File).Close,
		rename: func(fd int, from, to string, noReplace bool) error {
			if noReplace {
				return posixfs.RenameNoReplace(fd, from, to)
			}
			return unix.Renameat(fd, from, fd, to)
		},
		syncDir: posixfs.Sync,
	}
}

func (s *FileStore) fileOperations() fileOperations {
	if s.ops != nil {
		return *s.ops
	}
	return defaultFileOperations()
}

// OpenFileStore validates or creates the owner-only 0700 state directory and
// prepares atomic installation-state persistence.
func OpenFileStore(dirPath string) (*FileStore, error) {
	if dirPath == "" {
		return nil, errors.New("state directory path required")
	}
	dirFD, err := openVerifiedDir(dirPath)
	if err != nil {
		return nil, err
	}
	_ = unix.Close(dirFD)
	return &FileStore{
		dirPath:  dirPath,
		bootPath: bootIDPath,
	}, nil
}

// Load verifies the state directory, HMAC key, and protected installation
// record. When enrolled is true and install.state is absent, it fails with
// ErrMissingStateRecord rather than silently zeroing revision_floor (ADR-089).
func (s *FileStore) Load(expected ExpectedBinding, enrolled bool) (rec *Record, exists bool, resultErr error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	dirFD, err := openVerifiedDir(s.dirPath)
	if err != nil {
		return nil, false, err
	}
	defer func() {
		if cErr := unix.Close(dirFD); cErr != nil && resultErr == nil {
			rec, exists, resultErr = nil, false, errors.New("state storage: directory close failed")
		}
	}()
	if err := filelock.Acquire(dirFD); err != nil {
		return nil, false, errors.New("state storage: lock failed")
	}
	return s.loadAt(dirFD, expected, enrolled)
}

// loadAt runs under both the store mutex and the directory flock (ADR-108).
func (s *FileStore) loadAt(dirFD int, expected ExpectedBinding, enrolled bool) (*Record, bool, error) {
	keyData, keyExists, err := readProtectedFileAt(dirFD, hmacKeyFile, HMACKeySize)
	if err != nil {
		return nil, false, ErrKeyCorruptOrMissing
	}
	stateData, stateExists, err := readProtectedFileAt(dirFD, installStateFile, MaxRecordBytes)
	if err != nil {
		return nil, false, ErrCorruptRecord
	}

	if stateExists && !keyExists {
		return nil, false, ErrKeyCorruptOrMissing
	}
	if !stateExists && enrolled {
		return nil, false, ErrMissingStateRecord
	}

	if keyExists {
		key, kErr := NewHMACKey(keyData)
		clear(keyData)
		if kErr != nil {
			return nil, false, kErr
		}
		s.hmacKey = key
		s.hasKey = true
	} else {
		key, kErr := GenerateHMACKey()
		if kErr != nil {
			return nil, false, kErr
		}
		rawKey, ok := key.bytes()
		if !ok {
			return nil, false, ErrKeyCorruptOrMissing
		}
		wErr := s.writeAtomicAt(dirFD, hmacKeyFile, rawKey[:], true)
		clear(rawKey[:])
		if wErr != nil {
			return nil, false, wErr
		}
		s.hmacKey = key
		s.hasKey = true
	}

	if !stateExists {
		if enrolled {
			return nil, false, ErrMissingStateRecord
		}
		return nil, false, nil
	}

	decoded, err := DecodeAndVerifyRecord(s.hmacKey, stateData, &expected)
	if err != nil {
		return nil, false, err
	}
	return decoded, true, nil
}

// Save atomically persists an ADR-089 v2 record using temp write + fsync +
// rename + directory fsync + read-back verification.
func (s *FileStore) Save(rec Record) (resultErr error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	dirFD, err := openVerifiedDir(s.dirPath)
	if err != nil {
		return err
	}
	defer func() {
		if cErr := unix.Close(dirFD); cErr != nil && resultErr == nil {
			resultErr = errors.New("state storage: directory close failed")
		}
	}()
	if err := filelock.Acquire(dirFD); err != nil {
		return errors.New("state storage: lock failed")
	}

	if !s.hasKey {
		keyData, keyExists, kErr := readProtectedFileAt(dirFD, hmacKeyFile, HMACKeySize)
		if kErr != nil {
			return ErrKeyCorruptOrMissing
		}
		if keyExists {
			key, nErr := NewHMACKey(keyData)
			clear(keyData)
			if nErr != nil {
				return nErr
			}
			s.hmacKey = key
			s.hasKey = true
		} else {
			// Refuse silent key creation if an install.state file already exists.
			if _, stateExists, sErr := readProtectedFileAt(dirFD, installStateFile, MaxRecordBytes); sErr != nil || stateExists {
				return ErrKeyCorruptOrMissing
			}
			key, gErr := GenerateHMACKey()
			if gErr != nil {
				return gErr
			}
			rawKey, ok := key.bytes()
			if !ok {
				return ErrKeyCorruptOrMissing
			}
			wErr := s.writeAtomicAt(dirFD, hmacKeyFile, rawKey[:], true)
			clear(rawKey[:])
			if wErr != nil {
				return wErr
			}
			s.hmacKey = key
			s.hasKey = true
		}
	}

	// Never replace an authenticated record with a lower floor. Reading and
	// verifying the previous record while holding the directory lock makes this
	// check part of the same serialized operation as the replacement (ADR-089,
	// SG-16).
	previousData, previousExists, previousErr := readProtectedFileAt(dirFD, installStateFile, MaxRecordBytes)
	if previousErr != nil {
		return ErrCorruptRecord
	}
	if previousExists {
		previous, verifyErr := DecodeAndVerifyRecord(s.hmacKey, previousData, nil)
		if verifyErr != nil {
			return verifyErr
		}
		if rec.RevisionFloor < previous.RevisionFloor {
			return ErrRevisionRollback
		}
	}

	encoded, err := EncodeRecord(s.hmacKey, rec)
	if err != nil {
		return err
	}
	return s.writeAtomicAt(dirFD, installStateFile, encoded, false)
}

// Invalidate removes any persisted state record and rotates the local HMAC key
// only after state removal is durable (ADR-058).
func (s *FileStore) Invalidate() (resultErr error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	dirFD, err := openVerifiedDir(s.dirPath)
	if err != nil {
		return err
	}
	defer func() {
		if cErr := unix.Close(dirFD); cErr != nil && resultErr == nil {
			resultErr = errors.New("state storage: directory close failed")
		}
	}()
	if err := filelock.Acquire(dirFD); err != nil {
		return errors.New("state storage: lock failed")
	}

	if err := unlinkIfOwnedRegular(dirFD, installStateFile); err != nil {
		return err
	}
	if err := s.fileOperations().syncDir(dirFD); err != nil {
		return errors.New("state storage: directory sync failed")
	}

	// Rotate the HMAC key after invalidation so prior records can never validate.
	newKey, err := GenerateHMACKey()
	if err != nil {
		return err
	}
	rawKey, ok := newKey.bytes()
	if !ok {
		return ErrKeyCorruptOrMissing
	}
	wErr := s.writeAtomicAt(dirFD, hmacKeyFile, rawKey[:], false)
	clear(rawKey[:])
	if wErr != nil {
		return wErr
	}
	s.hmacKey = newKey
	s.hasKey = true
	return nil
}

func openVerifiedDir(path string) (int, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return -1, errors.New("state storage: invalid directory path")
	}
	abs = filepath.Clean(abs)
	fd, err := unix.Open(string(filepath.Separator), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, errors.New("state storage: open root failed")
	}
	parts := strings.Split(strings.TrimPrefix(abs, string(filepath.Separator)), string(filepath.Separator))
	for i, part := range parts {
		if part == "" {
			continue
		}
		next, openErr := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if openErr == unix.ENOENT && i == len(parts)-1 {
			if mkErr := unix.Mkdirat(fd, part, 0o700); mkErr != nil && mkErr != unix.EEXIST {
				_ = unix.Close(fd)
				return -1, errors.New("state storage: mkdir failed")
			}
			next, openErr = unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		}
		if openErr != nil {
			_ = unix.Close(fd)
			return -1, errors.New("state storage: directory open failed")
		}
		_ = unix.Close(fd)
		fd = next
	}
	if !verifyDirFD(fd) {
		_ = unix.Close(fd)
		return -1, errors.New("state storage: directory ownership or mode invalid")
	}
	return fd, nil
}

func verifyDirFD(fd int) bool {
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil {
		return false
	}
	uid := os.Geteuid()
	if uid < 0 || uint64(uid) > math.MaxUint32 {
		return false
	}
	return st.Mode&unix.S_IFMT == unix.S_IFDIR && st.Mode&0o7777 == 0o700 && st.Uid == uint32(uid)
}

func validFileStat(st *unix.Stat_t) bool {
	uid := os.Geteuid()
	if uid < 0 || uint64(uid) > math.MaxUint32 {
		return false
	}
	return st.Mode&unix.S_IFMT == unix.S_IFREG && st.Mode&0o7777 == 0o600 && st.Uid == uint32(uid) && st.Nlink == 1
}

func readProtectedFileAt(dirFD int, name string, maxBytes int) (data []byte, exists bool, resultErr error) {
	fd, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err == unix.ENOENT {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, errors.New("state storage: open failed")
	}
	file := os.NewFile(uintptr(fd), "")
	defer func() {
		if cErr := file.Close(); cErr != nil && resultErr == nil {
			data, exists, resultErr = nil, true, errors.New("state storage: close failed")
		}
	}()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || !validFileStat(&st) || st.Size <= 0 || st.Size > int64(maxBytes) {
		return nil, true, errors.New("state storage: invalid file metadata")
	}
	data, err = io.ReadAll(io.LimitReader(file, int64(maxBytes)+1))
	if err != nil || len(data) > maxBytes || int64(len(data)) != st.Size {
		return nil, true, errors.New("state storage: invalid file read")
	}
	return data, true, nil
}

func unlinkIfOwnedRegular(dirFD int, name string) error {
	var st unix.Stat_t
	err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return errors.New("state storage: stat failed")
	}
	uid := os.Geteuid()
	if uid < 0 || uint64(uid) > math.MaxUint32 || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uint32(uid) {
		return errors.New("state storage: refusing to unlink non-owned or non-regular entry")
	}
	if err := unix.Unlinkat(dirFD, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return errors.New("state storage: unlink failed")
	}
	return nil
}

func (s *FileStore) writeAtomicAt(dirFD int, target string, data []byte, noReplace bool) error {
	ops := s.fileOperations()
	if len(data) == 0 || len(data) > MaxRecordBytes {
		return errors.New("state storage: invalid record size")
	}
	oldMask := unix.Umask(0o077)
	defer unix.Umask(oldMask)

	var tempName string
	fd := -1
	for attempt := 0; attempt < 5; attempt++ {
		var suffix [16]byte
		if _, err := rand.Read(suffix[:]); err != nil {
			return errors.New("state storage: random temp name failed")
		}
		tempName = ".install-state-" + hex.EncodeToString(suffix[:]) + ".tmp"
		var openErr error
		fd, openErr = unix.Openat(dirFD, tempName, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		if openErr == nil {
			break
		}
		if openErr != unix.EEXIST {
			return errors.New("state storage: create temp failed")
		}
	}
	if fd < 0 {
		return errors.New("state storage: exhausted temp attempts")
	}
	removeTemp := true
	defer func() {
		if removeTemp {
			_ = unix.Unlinkat(dirFD, tempName, 0)
		}
	}()

	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || !validFileStat(&st) || st.Size != 0 {
		_ = unix.Close(fd)
		return errors.New("state storage: temp file metadata invalid")
	}
	file := os.NewFile(uintptr(fd), "")
	if n, err := ops.write(file, data); err != nil || n != len(data) {
		_ = file.Close()
		return errors.New("state storage: write failed")
	}
	if err := ops.syncFile(file); err != nil {
		_ = file.Close()
		return errors.New("state storage: file sync failed")
	}
	if err := ops.closeFile(file); err != nil {
		return errors.New("state storage: close failed")
	}

	if err := ops.rename(dirFD, tempName, target, noReplace); err != nil {
		return errors.New("state storage: atomic rename failed")
	}
	removeTemp = false

	if err := ops.syncDir(dirFD); err != nil {
		return errors.New("state storage: directory sync failed")
	}
	stored, exists, err := readProtectedFileAt(dirFD, target, MaxRecordBytes)
	if err != nil || !exists || !bytes.Equal(stored, data) {
		return errors.New("state storage: readback verification failed")
	}
	return nil
}
