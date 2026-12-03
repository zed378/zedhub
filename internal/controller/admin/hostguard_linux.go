//go:build linux

package admin

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/store"
)

type linuxHostGuard struct {
	getEUID     func() int
	requiredUID uint32
}

func newDefaultHostGuard() HostGuard {
	return &linuxHostGuard{
		getEUID:     os.Geteuid,
		requiredUID: 0,
	}
}

func (g *linuxHostGuard) CheckAdminPrivilege() error {
	if g.getEUID == nil || g.getEUID() != 0 {
		return ErrPermissionDenied
	}
	return nil
}

func (g *linuxHostGuard) VerifyExistingDB(dbPath string) error {
	if err := g.CheckAdminPrivilege(); err != nil {
		return err
	}
	absPath, err := normalizeAbsolutePath(dbPath)
	if err != nil {
		return err
	}
	dirPath := filepath.Dir(absPath)
	base := filepath.Base(absPath)

	dirFD, err := openExistingDirNoFollow(dirPath, g.requiredUID)
	if err != nil {
		return err
	}
	defer func() { _ = syscall.Close(dirFD) }()

	if err := verifyFileAt(dirFD, base, g.requiredUID, true); err != nil {
		return err
	}
	for _, suffix := range []string{"-wal", "-shm", ".migrate.lock"} {
		if err := verifyFileAt(dirFD, base+suffix, g.requiredUID, false); err != nil {
			return err
		}
	}
	return nil
}

func (g *linuxHostGuard) PrepareDaemonDB(dbPath string) error {
	if err := g.CheckAdminPrivilege(); err != nil {
		return err
	}
	absPath, err := normalizeAbsolutePath(dbPath)
	if err != nil {
		return err
	}
	dirPath := filepath.Dir(absPath)
	base := filepath.Base(absPath)

	dirFD, err := openOrCreateDirNoFollow(dirPath, g.requiredUID)
	if err != nil {
		return err
	}
	defer func() { _ = syscall.Close(dirFD) }()

	if err := ensureOrVerifyFileAt(dirFD, base, g.requiredUID); err != nil {
		return err
	}
	for _, suffix := range []string{"-wal", "-shm", ".migrate.lock"} {
		if err := verifyFileAt(dirFD, base+suffix, g.requiredUID, false); err != nil {
			return err
		}
	}
	return nil
}

func (g *linuxHostGuard) EnsureDaemonSidecars(dbPath string) error {
	absPath, err := normalizeAbsolutePath(dbPath)
	if err != nil {
		return err
	}
	dirFD, err := openExistingDirNoFollow(filepath.Dir(absPath), g.requiredUID)
	if err != nil {
		return err
	}
	defer func() { _ = syscall.Close(dirFD) }()

	base := filepath.Base(absPath)
	for _, suffix := range []string{"-wal", "-shm", ".migrate.lock"} {
		name := base + suffix
		fd, openErr := syscall.Openat(dirFD, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
		if openErr == syscall.ENOENT {
			continue
		}
		if openErr != nil {
			return ErrUnsafeDBStorage
		}
		var st syscall.Stat_t
		statErr := syscall.Fstat(fd, &st)
		if statErr != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 || st.Uid != g.requiredUID {
			_ = syscall.Close(fd)
			return ErrUnsafeDBStorage
		}
		if st.Mode&0o7777 != 0o600 {
			if chmodErr := syscall.Fchmod(fd, 0o600); chmodErr != nil {
				_ = syscall.Close(fd)
				return ErrUnsafeDBStorage
			}
		}
		_ = syscall.Close(fd)
	}
	return nil
}

func (g *linuxHostGuard) LoadPepper(pepperPath, dbDir string) (pepper.Secret, error) {
	return pepper.LoadFile(pepperPath, dbDir)
}

func normalizeAbsolutePath(p string) (string, error) {
	if strings.TrimSpace(p) == "" {
		return "", store.ErrInvalidInput
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", store.ErrInvalidInput
	}
	clean := filepath.Clean(abs)
	if clean == string(filepath.Separator) || strings.HasSuffix(clean, string(filepath.Separator)) {
		return "", store.ErrInvalidInput
	}
	return clean, nil
}

func openExistingDirNoFollow(dirPath string, requiredUID uint32) (int, error) {
	fd, err := openDirChain(dirPath, false)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return -1, store.ErrSchemaUninitialized
		}
		return -1, ErrUnsafeDBStorage
	}
	if !verifyDirFD(fd, requiredUID) {
		_ = syscall.Close(fd)
		return -1, ErrUnsafeDBStorage
	}
	return fd, nil
}

func openOrCreateDirNoFollow(dirPath string, requiredUID uint32) (int, error) {
	fd, err := openDirChain(dirPath, true)
	if err != nil {
		return -1, ErrUnsafeDBStorage
	}
	if !verifyDirFD(fd, requiredUID) {
		_ = syscall.Close(fd)
		return -1, ErrUnsafeDBStorage
	}
	return fd, nil
}

func openDirChain(dirPath string, createFinal bool) (int, error) {
	fd, err := syscall.Open(string(filepath.Separator), syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	parts := strings.Split(strings.TrimPrefix(dirPath, string(filepath.Separator)), string(filepath.Separator))
	for i, part := range parts {
		if part == "" {
			continue
		}
		next, openErr := syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if openErr == syscall.ENOENT && createFinal && i == len(parts)-1 {
			if mkErr := syscall.Mkdirat(fd, part, 0o700); mkErr != nil && mkErr != syscall.EEXIST {
				_ = syscall.Close(fd)
				return -1, mkErr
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
	return fd, nil
}

func verifyDirFD(fd int, requiredUID uint32) bool {
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil {
		return false
	}
	return st.Mode&syscall.S_IFMT == syscall.S_IFDIR && st.Mode&0o7777 == 0o700 && st.Uid == requiredUID
}

func verifyFileAt(dirFD int, name string, requiredUID uint32, mustExist bool) error {
	fd, err := syscall.Openat(dirFD, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err == syscall.ENOENT {
		if mustExist {
			return store.ErrSchemaUninitialized
		}
		return nil
	}
	if err != nil {
		return ErrUnsafeDBStorage
	}
	defer func() { _ = syscall.Close(fd) }()

	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil {
		return ErrUnsafeDBStorage
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 || st.Uid != requiredUID || st.Mode&0o7777 != 0o600 {
		return ErrUnsafeDBStorage
	}
	return nil
}

func ensureOrVerifyFileAt(dirFD int, name string, requiredUID uint32) error {
	err := verifyFileAt(dirFD, name, requiredUID, true)
	if err == nil {
		return nil
	}
	if !errors.Is(err, store.ErrSchemaUninitialized) {
		return err
	}
	fd, createErr := syscall.Openat(dirFD, name, syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if createErr == syscall.EEXIST {
		return verifyFileAt(dirFD, name, requiredUID, true)
	}
	if createErr != nil {
		return ErrUnsafeDBStorage
	}
	defer func() { _ = syscall.Close(fd) }()

	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil {
		return ErrUnsafeDBStorage
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 || st.Uid != requiredUID || st.Mode&0o7777 != 0o600 {
		return ErrUnsafeDBStorage
	}
	return nil
}
