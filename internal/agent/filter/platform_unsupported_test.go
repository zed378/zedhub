//go:build !linux

package filter

import (
	"context"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
)

func TestAB10_UnsupportedPlatformConstructorRefuses(t *testing.T) {
	if got := ErrUnsupportedPlatform.Error(); got != "nftables packet filter is unsupported on this operating system" {
		t.Fatalf("platform refusal = %q", got)
	}
	// ADR-033 does not authorize a permissive substitute for the P1 Linux filter.
	for _, cfg := range []Config{{}, {InterfaceName: "zhlab-u409"}, {InterfaceName: "invalid/name"}} {
		manager, err := NewManager(cfg)
		if manager != nil || err != ErrUnsupportedPlatform {
			t.Fatalf("NewManager() = %v, %v; want nil, ErrUnsupportedPlatform", manager, err)
		}
	}
}

func TestAB10_UnsupportedPlatformOperationsRefuse(t *testing.T) {
	manager := &NFTManager{}
	ctx := context.Background()
	checks := []struct {
		name string
		run  func() error
	}{
		{"ensure closed", func() error { return manager.EnsureClosedTable(ctx, true) }},
		{"close gate", func() error { return manager.CloseGate(ctx) }},
		{"version refusal", func() error { return manager.CloseGateOnVersionRefusal(ctx) }},
		{"flush live sets", func() error { return manager.FlushLiveSets(ctx) }},
		{"replace sets", func() error { return manager.ReplaceSets(ctx, admission.FilterPolicy{}) }},
		{"open gate", func() error { return manager.OpenGate(ctx, time.Second) }},
		{"delete table", func() error { return manager.DeleteTable(ctx) }},
	}
	for _, check := range checks {
		t.Run(check.name, func(t *testing.T) {
			if err := check.run(); err != ErrUnsupportedPlatform {
				t.Fatalf("operation error = %v; want ErrUnsupportedPlatform", err)
			}
		})
	}
	if snapshot, err := manager.VerifyStaticSets(ctx, admission.FilterPolicy{}, ""); snapshot != nil || err != ErrUnsupportedPlatform {
		t.Fatalf("VerifyStaticSets() = %v, %v; want nil, ErrUnsupportedPlatform", snapshot, err)
	}
}
