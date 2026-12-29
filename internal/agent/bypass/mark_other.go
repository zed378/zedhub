//go:build !linux && !windows

package bypass

import "syscall"

// Control does nothing: a tunnel exists on Linux and Windows only.
func Control(string, string, syscall.RawConn) error { return nil }
