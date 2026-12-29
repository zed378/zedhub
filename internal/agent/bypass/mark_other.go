//go:build !linux

package bypass

import "syscall"

// Control does nothing: exit nodes are supported on Linux only.
func Control(string, string, syscall.RawConn) error { return nil }
