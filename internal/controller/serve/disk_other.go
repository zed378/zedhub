//go:build !linux

package serve

// The controller runs on Linux only.
func diskUsage(string) func() (free, size uint64, ok bool) { return nil }
