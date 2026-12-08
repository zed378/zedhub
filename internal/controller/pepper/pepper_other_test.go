//go:build !linux

package pepper

import (
	"errors"
	"testing"
)

func TestLoadFile_UnsupportedNonLinux(t *testing.T) {
	secret, err := LoadFile("pepper.key", "db")
	if !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatalf("LoadFile non-Linux err = %v, want ErrUnsupportedPlatform", err)
	}
	if err.Error() != "controller pepper verification is supported only on Linux" {
		t.Fatalf("LoadFile non-Linux diagnostic = %q", err.Error())
	}
	if data, ok := secret.Bytes(); ok || data != [Size]byte{} {
		t.Fatal("LoadFile returned initialized secret on unsupported platform")
	}
}
