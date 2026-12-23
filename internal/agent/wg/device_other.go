//go:build !linux

package wg

import "context"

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

// MuxBind returns nil because userspace wireguard-go does not run outside Linux.
func (*Manager) MuxBind() *MuxBind { return nil }

// SupportsPeerPaths reports whether the manager supports path-managed WireGuard peers.
func (*Manager) SupportsPeerPaths() bool { return false }
