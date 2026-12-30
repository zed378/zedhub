package serve

import "golang.org/x/sys/unix"

// diskUsage reads the file system of dir. Free is what the service may still use.
func diskUsage(dir string) func() (free, size uint64, ok bool) {
	return func() (uint64, uint64, bool) {
		var s unix.Statfs_t
		if err := unix.Statfs(dir, &s); err != nil || s.Bsize <= 0 {
			return 0, 0, false
		}
		block := uint64(s.Bsize) // #nosec G115 -- positive, checked above
		return s.Bavail * block, s.Blocks * block, true
	}
}
