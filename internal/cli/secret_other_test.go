//go:build !linux && !windows && !darwin

package cli

import (
	"errors"
	"testing"
)

// P1-12 must refuse secret input when protected custody is unavailable (AB-21).
func TestAB21_UnsupportedSecretInput(t *testing.T) {
	for _, path := range []string{"", "unused", "SYNTHETIC_SECRET_PLATFORM"} {
		t.Run(path, func(t *testing.T) {
			b, err := readSecretFile(path)
			if b != nil || !errors.Is(err, errSecretInput) {
				t.Fatal("unsupported secret input did not fail closed")
			}
		})
	}
}
