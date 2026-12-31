//go:build !windows

package backup

import "os"

func syncDir(dir string) error {
	// #nosec G304 -- directory that root configured.
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := f.Sync()
	closeErr := f.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

// renameNoReplace publishes src at dst without ever replacing an existing file.
func renameNoReplace(src, dst string) error {
	if err := os.Link(src, dst); err != nil {
		return err
	}
	return os.Remove(src)
}
