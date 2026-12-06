package hostlinux

import (
	"errors"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/config"
	"github.com/zed378/zedhub/internal/agent/wg"
)

func TestAB10_AB21_InvalidConfigRejectedBeforeConstruction(t *testing.T) {
	for _, name := range []string{"", "zhlab-bad;secret", strings.Repeat("a", 16), "eth*", "../secret"} {
		t.Run(name, func(t *testing.T) {
			cfg := config.Config{InterfaceName: name, ListenPort: 51820}
			if _, _, err := hostConfigs(cfg); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("invalid interface classification = %v", err)
			}
			if _, _, err := hostConfigs(cfg); err != nil && strings.Contains(err.Error(), name) && name != "" {
				t.Fatal("configuration value disclosed in error")
			}
		})
	}
	if _, _, err := hostConfigs(config.Config{InterfaceName: "zhlab-wg"}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("zero port classification = %v", err)
	}
}

func TestHostConfigsPreserveInterfaceAndPort(t *testing.T) {
	for _, name := range []string{"zedhub0", "zhlab-wg", "zhlab-123456789"} {
		wc, fc, err := hostConfigs(config.Config{InterfaceName: name, ListenPort: 54321})
		if err != nil {
			t.Fatal(err)
		}
		if wc.InterfaceName != name || fc.InterfaceName != name || wc.ListenPort != 54321 {
			t.Fatal("host constructors lost configured interface or port")
		}
		if wc.Backend != wg.BackendUserspace || fc.TableName != "zedhub_filter" || fc.NFTBinary != "nft" {
			t.Fatal("host configuration bypassed the P1 backend or filter")
		}
	}
}
