//go:build windows

package hostlinux

import (
	"errors"
	"testing"

	"github.com/zed378/zedhub/internal/agent/config"
)

// Hard rule 5: the filter that the installer opens must be the one in front of
// WireGuard. A second filter would look open and protect nothing.
func TestAB11_OneFilterForInstallerAndWireGuard(t *testing.T) {
	cfg := config.Config{InterfaceName: "zedhub0", ListenPort: 51820}
	dp, err := NewDataplane(cfg)
	if err != nil {
		t.Fatal(err)
	}
	f, err := NewFilter(cfg, dp)
	if err != nil || f != dp.(*windowsDataplane).filter {
		t.Fatalf("filter = %v, %v", f, err)
	}
	if _, err := NewFilter(cfg, nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("a filter without its device: %v", err)
	}
	if err := dp.Close(); err != nil {
		t.Fatal(err)
	}
}
