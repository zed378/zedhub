//go:build !linux && !windows

package bootstrap_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
	"github.com/zed378/zedhub/internal/agent/bootstrap"
	"github.com/zed378/zedhub/internal/agent/config"
	"github.com/zed378/zedhub/internal/agent/filter"
	"github.com/zed378/zedhub/internal/agent/hostlinux"
	"github.com/zed378/zedhub/internal/agent/wg"
)

// TestAB10_PlatformStubsRefuseOperations protects the P1 Linux boundary: cross
// compilation must not turn unavailable host controls into success (ADR-033,
// P1-10). macOS has custody and a socket, but no data plane yet (ADR-223). Cleanup-only Close methods own no resources on these stubs.
func TestAB10_PlatformStubsRefuseOperations(t *testing.T) {
	ctx := context.Background()
	device, nft := &wg.Manager{}, &filter.NFTManager{}
	for _, tc := range []struct {
		name string
		run  func() error
		want error
	}{
		{"bootstrap", func() error { return bootstrap.Run(ctx, bootstrap.Options{}) }, bootstrap.ErrUnsupported},
		{"host_dataplane", func() error {
			_, err := hostlinux.NewDataplane(config.Config{InterfaceName: "zhlab-wg", ListenPort: 51820})
			return err
		}, hostlinux.ErrUnsupportedPlatform},
		{"host_filter", func() error {
			_, err := hostlinux.NewFilter(config.Config{InterfaceName: "zhlab-wg", ListenPort: 51820}, nil)
			return err
		}, hostlinux.ErrUnsupportedPlatform},
		{"WG_new", func() error { _, err := wg.NewManager(wg.ManagerConfig{}); return err }, wg.ErrUnsupportedPlatform},
		{"WG_ensure", func() error { return device.EnsureDevice(ctx, false) }, wg.ErrUnsupportedPlatform},
		{"WG_apply", func() error { return device.Apply(ctx, wg.DeviceSpec{}) }, wg.ErrUnsupportedPlatform},
		{"WG_verify", func() error { return device.Verify(ctx, wg.DeviceSpec{}) }, wg.ErrUnsupportedPlatform},
		{"WG_isolate", func() error { return device.Isolate(ctx) }, wg.ErrUnsupportedPlatform},
		{"WG_teardown", func() error { return device.Teardown(ctx) }, wg.ErrUnsupportedPlatform},
		{"WG_handshakes", func() error { _, err := device.PeerHandshakes(ctx); return err }, wg.ErrUnsupportedPlatform},
		{"filter_new", func() error { _, err := filter.NewManager(filter.Config{}); return err }, filter.ErrUnsupportedPlatform},
		{"filter_ensure", func() error { return nft.EnsureClosedTable(ctx, false) }, filter.ErrUnsupportedPlatform},
		{"filter_close", func() error { return nft.CloseGate(ctx) }, filter.ErrUnsupportedPlatform},
		{"filter_version_refusal", func() error { return nft.CloseGateOnVersionRefusal(ctx) }, filter.ErrUnsupportedPlatform},
		{"filter_flush", func() error { return nft.FlushLiveSets(ctx) }, filter.ErrUnsupportedPlatform},
		{"filter_replace", func() error { return nft.ReplaceSets(ctx, admission.FilterPolicy{}) }, filter.ErrUnsupportedPlatform},
		{"filter_verify", func() error { _, err := nft.VerifyStaticSets(ctx, admission.FilterPolicy{}, ""); return err }, filter.ErrUnsupportedPlatform},
		{"filter_open", func() error { return nft.OpenGate(ctx, time.Second) }, filter.ErrUnsupportedPlatform},
		{"filter_delete", func() error { return nft.DeleteTable(ctx) }, filter.ErrUnsupportedPlatform},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.run(); !errors.Is(err, tc.want) {
				t.Fatalf("got %v; want %v", err, tc.want)
			}
		})
	}
}
