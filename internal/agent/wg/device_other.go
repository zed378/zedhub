//go:build !linux && !windows && !darwin

package wg

import (
	"context"
	"net/netip"
)

// Manager is unavailable outside Linux in P1.
type Manager struct{}

// NewManager returns ErrUnsupportedPlatform on non-Linux operating systems.
func NewManager(ManagerConfig) (*Manager, error) {
	return nil, ErrUnsupportedPlatform
}

// Close is a no-op on unsupported platforms.
func (*Manager) Close() error { return nil }

// EnsureDevice returns ErrUnsupportedPlatform.
func (*Manager) EnsureDevice(context.Context, bool) error { return ErrUnsupportedPlatform }

// Apply returns ErrUnsupportedPlatform.
func (*Manager) Apply(context.Context, DeviceSpec) error { return ErrUnsupportedPlatform }

// Verify returns ErrUnsupportedPlatform.
func (*Manager) Verify(context.Context, DeviceSpec) error { return ErrUnsupportedPlatform }

// Isolate returns ErrUnsupportedPlatform.
func (*Manager) Isolate(context.Context) error { return ErrUnsupportedPlatform }

// Teardown returns ErrUnsupportedPlatform.
func (*Manager) Teardown(context.Context) error { return ErrUnsupportedPlatform }

// RefreshRoutes returns ErrUnsupportedPlatform.
func (*Manager) RefreshRoutes(context.Context) error { return ErrUnsupportedPlatform }

// SetExit returns ErrUnsupportedPlatform.
func (*Manager) SetExit(context.Context, ExitRouting) error { return ErrUnsupportedPlatform }

// LocalNetworks returns ErrUnsupportedPlatform.
func (*Manager) LocalNetworks(context.Context) ([]netip.Prefix, error) {
	return nil, ErrUnsupportedPlatform
}

// RouteConflicts returns nil because no route is installed outside Linux.
func (*Manager) RouteConflicts() []netip.Prefix { return nil }

// MuxBind returns nil because userspace wireguard-go does not run outside Linux.
func (*Manager) MuxBind() *MuxBind { return nil }

// SupportsPeerPaths reports whether the manager supports path-managed WireGuard peers.
func (*Manager) SupportsPeerPaths() bool { return false }
