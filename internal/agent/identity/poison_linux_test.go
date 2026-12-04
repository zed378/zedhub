//go:build linux

package identity

import (
	"golang.org/x/sys/unix"
	"os"
)

func poisonFile(path, attack string) error {
	switch attack {
	case "symlink", "directory", "fifo":
		if err := os.Remove(path); err != nil {
			return err
		}
		switch attack {
		case "symlink":
			return os.Symlink("missing", path)
		case "directory":
			return os.Mkdir(path, 0o700)
		default:
			return unix.Mkfifo(path, 0o600)
		}
	case "hardlink":
		return os.Link(path, path+".link")
	case "mode":
		return os.Chmod(path, 0o640)
	case "owner":
		return os.Chown(path, 65534, 65534)
	case "oversize":
		return os.WriteFile(path, make([]byte, 4097), 0o600)
	default:
		return os.WriteFile(path, []byte("{}"), 0o600)
	}
}
