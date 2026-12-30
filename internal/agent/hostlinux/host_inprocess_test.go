//go:build windows || darwin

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
	if err != nil || f != dp.(*inProcessDataplane).filter {
		t.Fatalf("filter = %v, %v", f, err)
	}
	if _, err := NewFilter(cfg, nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("a filter without its device: %v", err)
	}
	if err := dp.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestAB13_ClockMovesForward(t *testing.T) {
	first := sleepingClock()
	for range 1_000_000 {
		if now := sleepingClock(); now != first {
			if first <= 0 || now < first {
				t.Fatalf("clock went from %d to %d", first, now)
			}
			return
		}
	}
	t.Fatal("clock stands still")
}
