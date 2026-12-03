//go:build !linux

package pepper

import (
	"errors"
	"testing"
)

func TestLoadFile_UnsupportedNonLinux(t *testing.T) {
	if _, err := LoadFile("pepper.key", "db"); !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatalf("LoadFile non-Linux err = %v, want ErrUnsupportedPlatform", err)
	}
}
