//go:build !linux && !windows

package bootstrap_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
	"github.com/zed378/zedhub/internal/agent/agentlock"
	"github.com/zed378/zedhub/internal/agent/bootstrap"
	"github.com/zed378/zedhub/internal/agent/cafile"
	"github.com/zed378/zedhub/internal/agent/config"
	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/filter"
	"github.com/zed378/zedhub/internal/agent/hostlinux"
	"github.com/zed378/zedhub/internal/agent/identity"
	"github.com/zed378/zedhub/internal/agent/localapi"
	"github.com/zed378/zedhub/internal/agent/state"
	"github.com/zed378/zedhub/internal/agent/wg"
	"github.com/zed378/zedhub/internal/cli/localclient"
)

// TestAB10_PlatformStubsRefuseOperations protects the P1 Linux boundary: cross
// compilation must not turn unavailable custody or host controls into success
// (ADR-033, P1-10). Cleanup-only Close methods own no resources on these stubs.
func TestAB10_PlatformStubsRefuseOperations(t *testing.T) {
	ctx := context.Background()
	ids, saved, device, nft, socket := &identity.FileStore{}, &state.FileStore{}, &wg.Manager{}, &filter.NFTManager{}, &localapi.Server{}
	for _, tc := range []struct {
		name string
		run  func() error
		want error
	}{
		{"bootstrap", func() error { return bootstrap.Run(ctx, bootstrap.Options{}) }, bootstrap.ErrUnsupported},
		{"CLI_transport", func() error { _, err := (localclient.Client{}).Call(ctx, "unused", "status", nil); return err }, localclient.ErrUnsupported},
		{"agentlock", func() error { _, err := agentlock.Acquire("unused"); return err }, agentlock.ErrUnsupported},
		{"config", func() error { _, err := config.Load("unused"); return err }, config.ErrUnsupported},
		{"CA", func() error { _, err := cafile.Load("unused"); return err }, cafile.ErrUnsupportedPlatform},
		{"proxy", func() error { _, err := control.LoadProxyConfig("unused", "unused"); return err }, control.ErrUnsupportedProxyConfig},
		{"host_dataplane", func() error {
			_, err := hostlinux.NewDataplane(config.Config{InterfaceName: "zhlab-wg", ListenPort: 51820})
			return err
		}, hostlinux.ErrUnsupportedPlatform},
		{"host_filter", func() error {
			_, err := hostlinux.NewFilter(config.Config{InterfaceName: "zhlab-wg", ListenPort: 51820}, nil)
			return err
		}, hostlinux.ErrUnsupportedPlatform},
		{"identity_open", func() error { _, err := identity.OpenFileStore("unused"); return err }, identity.ErrUnsupportedPlatform},
		{"identity_load", func() error { _, err := ids.Load(ctx, "unused"); return err }, identity.ErrUnsupportedPlatform},
		{"identity_save", func() error { return ids.Save(ctx, identity.Record{}) }, identity.ErrUnsupportedPlatform},
		{"pending_load", func() error { _, err := ids.LoadPending(ctx, "unused", "unused"); return err }, identity.ErrUnsupportedPlatform},
		{"pending_save", func() error { return ids.SavePending(ctx, identity.Pending{}) }, identity.ErrUnsupportedPlatform},
		{"pending_remove", func() error { return ids.RemovePending(ctx, identity.Pending{}) }, identity.ErrUnsupportedPlatform},
		{"pending_abandon", func() error { return ids.AbandonPending(ctx) }, identity.ErrUnsupportedPlatform},
		{"state_open", func() error { _, err := state.OpenFileStore("unused"); return err }, state.ErrUnsupportedPlatform},
		{"state_initialize", func() error { return saved.Initialize(state.ExpectedBinding{}, false) }, state.ErrUnsupportedPlatform},
		{"state_boot", func() error { _, err := saved.CurrentBootID(); return err }, state.ErrUnsupportedPlatform},
		{"state_load", func() error { _, _, err := saved.Load(state.ExpectedBinding{}, false); return err }, state.ErrUnsupportedPlatform},
		{"state_save", func() error { return saved.Save(state.Record{}) }, state.ErrUnsupportedPlatform},
		{"state_invalidate", saved.Invalidate, state.ErrUnsupportedPlatform},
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
	// P1-11's local transport currently exposes a fixed diagnostic rather than a
	// sentinel. Require that diagnostic on every operational entry point (AB-20).
	for _, tc := range []struct {
		name string
		run  func() error
	}{
		{"socket_new", func() error { _, err := localapi.NewServer(localapi.Config{}, nil); return err }},
		{"socket_listen", socket.Listen},
		{"socket_serve", func() error { return socket.Serve(ctx) }},
		{"socket_shutdown", func() error { return socket.Shutdown(ctx) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.run(); err == nil || err.Error() != "localapi: Unix peer authorization unsupported on this operating system" {
				t.Fatalf("expected fixed unsupported diagnostic, got %v", err)
			}
		})
	}
}
