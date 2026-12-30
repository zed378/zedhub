//go:build !linux && !windows && !darwin

package cafile

import (
	"errors"
	"testing"
)

func TestAB10_CAFileUnsupportedPlatform(t *testing.T) {
	if pool, err := Load("ignored"); pool != nil || !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatal("unsupported platform did not fail closed")
	}
}
