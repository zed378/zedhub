// Package hostdns configures and restores the host resolver for the agent's
// local loopback DNS listener (ADR-209).
package hostdns

import (
	"errors"
	"net/netip"
)

// Mode selects the host DNS integration backend.
type Mode string

const (
	ModeAuto     Mode = "auto"
	ModeResolved Mode = "systemd-resolved"
	ModeFile     Mode = "resolv.conf"
	ModeNone     Mode = "none"
)

// Config describes the listener and routing-only domains to install.
// Domains must not carry a leading "~" or a trailing dot. "." covers every name.
type Config struct {
	Interface string
	Listen    netip.AddrPort
	Domains   []string
}

// Options configures a host DNS manager.
type Options struct {
	StateDir string
	Mode     Mode
}

var (
	// ErrUnavailable reports that the host setup is not supported or must not
	// be changed; nothing was changed.
	ErrUnavailable = errors.New("host dns unavailable")
	// ErrModified reports that the managed resolv.conf was changed externally
	// and was left untouched.
	ErrModified = errors.New("host dns configuration was modified externally")
)
