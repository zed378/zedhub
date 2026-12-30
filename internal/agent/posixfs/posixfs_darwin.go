//go:build darwin

package posixfs

import (
	"os"

	"golang.org/x/sys/unix"
)

func RenameNoReplace(dirFD int, from, to string) error {
	return unix.RenameatxNp(dirFD, from, dirFD, to, unix.RENAME_EXCL)
}

func Sync(fd int) error {
	return syncWithFallback(func() error {
		_, err := unix.FcntlInt(uintptr(fd), unix.F_FULLFSYNC, 0)
		return err
	}, func() error { return unix.Fsync(fd) })
}

func SyncFile(f *os.File) error {
	raw, err := f.SyscallConn()
	if err == nil {
		var syncErr error
		err = raw.Control(func(fd uintptr) { syncErr = Sync(int(fd)) })
		if err == nil {
			err = syncErr
		}
	}
	if err != nil {
		return &os.PathError{Op: "sync", Path: f.Name(), Err: err}
	}
	return nil
}
