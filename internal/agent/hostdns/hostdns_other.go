//go:build !linux && !windows && !darwin

package hostdns

import (
	"context"
	"net/netip"
)

// Manager is unavailable outside Linux.
type Manager struct{}

// New returns a stub manager on non-Linux operating systems.
func New(Options) *Manager { return &Manager{} }

// Apply returns ErrUnavailable outside Linux.
func (*Manager) Apply(context.Context, Config) error { return ErrUnavailable }

// Restore is a no-op outside Linux.
func (*Manager) Restore(context.Context) error { return nil }

// Previous returns nil outside Linux.
func (*Manager) Previous() []netip.AddrPort { return nil }

// Upstreams returns nil outside Linux.
func (*Manager) Upstreams() []netip.AddrPort { return nil }

// Refresh returns ErrUnavailable outside Linux.
func (*Manager) Refresh() error { return ErrUnavailable }
