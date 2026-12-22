//go:build linux

package identity

import (
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// LoadOrCreate loads an existing relay Ed25519 identity key from dir or creates
// one exclusively with mode 0600 inside a root-owned 0700 directory. It never
// replaces an existing or damaged file and verifies all custody rules on opened
// descriptors (ADR-166, P2-04 section 14.1).
func LoadOrCreate(dir string) (Identity, error) {
	if os.Geteuid() != 0 {
		return Identity{}, ErrInvalidCustody
	}
	return loadOrCreateWithOwner(dir, 0)
}

func loadOrCreateWithOwner(dir string, expectedUID uint32) (Identity, error) {
	if strings.TrimSpace(dir) == "" {
		return Identity{}, ErrInvalidConfig
	}
	for _, part := range strings.Split(dir, string(filepath.Separator)) {
		if part == ".." {
			return Identity{}, ErrInvalidConfig
		}
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return Identity{}, ErrInvalidConfig
	}
	cleanDir := filepath.Clean(absDir)
	if cleanDir == string(filepath.Separator) || strings.HasSuffix(cleanDir, string(filepath.Separator)) {
		return Identity{}, ErrInvalidConfig
	}

	dirFD, err := openOrCreateDirNoFollow(cleanDir, expectedUID)
	if err != nil {
		return Identity{}, err
	}
	defer func() { _ = syscall.Close(dirFD) }()

	fd, err := syscall.Openat(dirFD, FileName, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err == nil {
		defer func() { _ = syscall.Close(fd) }()
		return readVerifiedFileFD(fd, expectedUID)
	}
	if !errors.Is(err, syscall.ENOENT) {
		return Identity{}, ErrInvalidCustody
	}

	seed, err := generateSeed()
	if err != nil {
		return Identity{}, err
	}
	defer clear(seed[:])

	createFD, err := syscall.Openat(dirFD, FileName, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if errors.Is(err, syscall.EEXIST) {
		existingFD, openErr := syscall.Openat(dirFD, FileName, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
		if openErr != nil {
			return Identity{}, ErrInvalidCustody
		}
		defer func() { _ = syscall.Close(existingFD) }()
		return readVerifiedFileFD(existingFD, expectedUID)
	}
	if err != nil {
		return Identity{}, ErrInvalidCustody
	}

	if err := verifyFileStat(createFD, expectedUID, false); err != nil {
		_ = syscall.Close(createFD)
		return Identity{}, err
	}
	if err := writeAll(createFD, seed[:]); err != nil {
		_ = syscall.Close(createFD)
		return Identity{}, ErrInvalidCustody
	}
	if err := syscall.Fsync(createFD); err != nil {
		_ = syscall.Close(createFD)
		return Identity{}, ErrInvalidCustody
	}
	if err := syscall.Close(createFD); err != nil {
		return Identity{}, ErrInvalidCustody
	}
	if err := syscall.Fsync(dirFD); err != nil {
		return Identity{}, ErrInvalidCustody
	}
	return fromSeed(seed)
}

func openOrCreateDirNoFollow(dirPath string, expectedUID uint32) (int, error) {
	fd, err := syscall.Open(string(filepath.Separator), syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, ErrInvalidCustody
	}
	parts := strings.Split(strings.TrimPrefix(dirPath, string(filepath.Separator)), string(filepath.Separator))
	for i, part := range parts {
		if part == "" {
			continue
		}
		next, openErr := syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if errors.Is(openErr, syscall.ENOENT) && i == len(parts)-1 {
			if mkErr := syscall.Mkdirat(fd, part, 0o700); mkErr != nil && !errors.Is(mkErr, syscall.EEXIST) {
				_ = syscall.Close(fd)
				return -1, ErrInvalidCustody
			}
			next, openErr = syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		}
		if openErr != nil {
			_ = syscall.Close(fd)
			return -1, ErrInvalidCustody
		}
		_ = syscall.Close(fd)
		fd = next
	}

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		_ = syscall.Close(fd)
		return -1, ErrInvalidCustody
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR || st.Mode&0o7777 != 0o700 || st.Uid != expectedUID {
		_ = syscall.Close(fd)
		return -1, ErrInvalidCustody
	}
	return fd, nil
}

func verifyFileStat(fd int, expectedUID uint32, checkSize bool) error {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return ErrInvalidCustody
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
		return ErrInvalidCustody
	}
	if st.Uid != expectedUID || st.Mode&0o7777 != 0o600 {
		return ErrInvalidCustody
	}
	if checkSize && st.Size != SeedSize {
		return ErrInvalidCustody
	}
	return nil
}

func readVerifiedFileFD(fd int, expectedUID uint32) (Identity, error) {
	if err := verifyFileStat(fd, expectedUID, true); err != nil {
		return Identity{}, err
	}
	var buf [SeedSize + 1]byte
	defer clear(buf[:])
	total := 0
	for total < len(buf) {
		n, err := syscall.Read(fd, buf[total:])
		if n > 0 {
			total += n
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return Identity{}, ErrInvalidCustody
		}
		if n == 0 {
			break
		}
	}
	if total != SeedSize {
		return Identity{}, ErrInvalidCustody
	}
	return loadFromBytes(buf[:SeedSize])
}

func writeAll(fd int, data []byte) error {
	written := 0
	for written < len(data) {
		n, err := syscall.Write(fd, data[written:])
		if n > 0 {
			written += n
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func generateSeed() ([SeedSize]byte, error) {
	var seed [SeedSize]byte
	if _, err := io.ReadFull(rand.Reader, seed[:]); err != nil {
		clear(seed[:])
		return [SeedSize]byte{}, ErrInvalidCustody
	}
	return seed, nil
}
