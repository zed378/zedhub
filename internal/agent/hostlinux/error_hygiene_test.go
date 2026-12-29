package hostlinux

import (
	"errors"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/config"
)

// AB-21: invalid host configuration never echoes caller-provided text.
func TestAB21_HostConfigErrorsDiscardRawInput(t *testing.T) {
	const canary = "synthetic-u325-secret-route.invalid"
	cfg := config.Config{InterfaceName: canary, ListenPort: 51820}
	_, dataplaneErr := NewDataplane(cfg)
	_, filterErr := NewFilter(cfg, nil)
	for _, err := range []error{dataplaneErr, filterErr} {
		if !errors.Is(err, ErrInvalidConfig) {
			t.Fatal("invalid host configuration lost its category")
		}
		if strings.Contains(err.Error(), canary) {
			t.Fatal("host configuration error exposed synthetic canary")
		}
	}
}
