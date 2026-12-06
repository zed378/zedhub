//go:build linux

package admin

import "syscall"

// setRestrictiveUmask makes serve-created database sidecars owner-only (ADR-066)
// and returns a restore function, so an in-process serve (tests, embedding) does
// not leave the process umask changed for unrelated files.
func setRestrictiveUmask() func() {
	old := syscall.Umask(0o077)
	return func() { syscall.Umask(old) }
}
