//go:build !linux && !windows && !darwin

package bootstrap_test

import (
	"context"
	"errors"
	"testing"

	"github.com/zed378/zedhub/internal/agent/agentlock"
	"github.com/zed378/zedhub/internal/agent/cafile"
	"github.com/zed378/zedhub/internal/agent/config"
	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/identity"
	"github.com/zed378/zedhub/internal/agent/localapi"
	"github.com/zed378/zedhub/internal/agent/state"
	"github.com/zed378/zedhub/internal/cli/localclient"
)

// TestAB20_CustodyStubsRefuseOperations is the custody half of the P1 boundary,
// for systems without protected files or an authorized socket (ADR-033).
func TestAB20_CustodyStubsRefuseOperations(t *testing.T) {
	ctx := context.Background()
	ids, saved, socket := &identity.FileStore{}, &state.FileStore{}, &localapi.Server{}
	for _, tc := range []struct {
		name string
		run  func() error
		want error
	}{
		{"CLI_transport", func() error { _, err := (localclient.Client{}).Call(ctx, "unused", "status", nil); return err }, localclient.ErrUnsupported},
		{"agentlock", func() error { _, err := agentlock.Acquire("unused"); return err }, agentlock.ErrUnsupported},
		{"config", func() error { _, err := config.Load("unused"); return err }, config.ErrUnsupported},
		{"CA", func() error { _, err := cafile.Load("unused"); return err }, cafile.ErrUnsupportedPlatform},
		{"proxy", func() error { _, err := control.LoadProxyConfig("unused", "unused"); return err }, control.ErrUnsupportedProxyConfig},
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
