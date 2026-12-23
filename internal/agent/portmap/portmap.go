// Package portmap asks the local router to forward one UDP port to the agent's
// WireGuard socket (P2-08, ADR-187). The router is untrusted: a mapping only
// adds a candidate that peers must still confirm (AB-06, AB-07).
package portmap

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"time"

	"github.com/zed378/zedhub/internal/diag"
)

// Lease limits (ADR-187, initial values).
const (
	RequestedLease = time.Hour
	MinLease       = 2 * time.Minute
)

var (
	// ErrNotOffered reports that the router gave no valid answer or does not
	// support the request. Only this error lets the next protocol try.
	ErrNotOffered = errors.New("portmap: not offered")
	// ErrRefused reports a valid answer that denies the mapping, or a lease that
	// is permanent or too short.
	ErrRefused = errors.New("portmap: refused")
)

// Protocol names a mapping protocol in events.
type Protocol uint8

// Protocols in the order in which they are tried.
const (
	ProtocolNone Protocol = iota
	ProtocolPCP
	ProtocolNATPMP
	ProtocolUPnP
)

func (p Protocol) String() string {
	switch p {
	case ProtocolPCP:
		return "pcp"
	case ProtocolNATPMP:
		return "nat_pmp"
	case ProtocolUPnP:
		return "upnp"
	default:
		return "none"
	}
}

// Request describes the one mapping of this agent. All fields come from the
// host, never from a router answer.
type Request struct {
	Gateway netip.Addr // IPv4 address of the router; the only accepted sender
	Source  netip.Addr // own IPv4 address toward the router
	Port    uint16     // WireGuard UDP port on this host
	// External is the address of an earlier grant, or the zero value.
	External netip.AddrPort
	// Nonce stays the same for the life of a mapping (RFC 6887 section 11.2).
	Nonce [12]byte
}

// Mapping is a grant of the router. The external address is unchecked.
type Mapping struct {
	External netip.AddrPort
	Lease    time.Duration // from MinLease to RequestedLease
}

// Client speaks one protocol. Calls stop at the context deadline, open their own
// sockets and leave nothing open. Errors wrap ErrNotOffered or ErrRefused and
// hold no address, port or router text (AB-21).
type Client interface {
	Protocol() Protocol
	// Map creates the mapping, or renews it when Request.External is set.
	Map(ctx context.Context, r Request) (Mapping, error)
	// Unmap deletes the mapping at Request.External.
	Unmap(ctx context.Context, r Request) error
}

// clampLease applies the lease limits to a grant.
func clampLease(d time.Duration) (time.Duration, error) {
	if d < MinLease {
		return 0, fmt.Errorf("%w: lease too short", ErrRefused)
	}
	return min(d, RequestedLease), nil
}

func (Request) String() string             { return diag.Redacted }
func (Request) GoString() string           { return diag.Redacted }
func (Request) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (Request) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

func (Mapping) String() string             { return diag.Redacted }
func (Mapping) GoString() string           { return diag.Redacted }
func (Mapping) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (Mapping) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }
