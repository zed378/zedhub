//go:build linux

package admin

import "syscall"

func setRestrictiveUmask() {
	syscall.Umask(0o077)
}
