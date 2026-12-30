//go:build !linux && !windows && !darwin

package hostlinux

import (
	"errors"
	"testing"

	"github.com/zed378/zedhub/internal/agent/config"
)

func TestUnsupportedPlatform(t *testing.T) {
	cfg := config.Config{InterfaceName: "zhlab-wg", ListenPort: 51820}
	if dp, err := NewDataplane(cfg); dp != nil || !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatalf("dataplane = %v, %v", dp, err)
	}
	if f, err := NewFilter(cfg, nil); f != nil || !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatalf("filter = %v, %v", f, err)
	}
}
