package wg

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"

	"github.com/zed378/zedhub/internal/diag"
	"golang.zx2c4.com/wireguard/conn"
)

const (
	// RelayIDSize is the binary UUID width identifying a relay instance
	// (P2-05 section 10.1 item 1).
	RelayIDSize = 16

	// RelayMinPacketBytes and RelayMaxPacketBytes bound WireGuard ciphertext
	// packets accepted from a relay (initial values, P2-05 SC-P205-11).
	RelayMinPacketBytes = 32
	RelayMaxPacketBytes = 1500
)

var (
	// ErrInvalidRelayEndpoint reports an invalid relay ID, peer key, or
	// synthetic address for a RelayEndpoint.
	ErrInvalidRelayEndpoint = errors.New("wg: invalid relay endpoint")
	// ErrNoRelaySender reports an outbound relay send when no RelaySender is registered.
	ErrNoRelaySender = errors.New("wg: no relay sender registered")
)

// RelayEndpoint identifies the source (relayID, peerPubKey) of an inbound
// relayed WireGuard packet so wireguard-go can reply (for example with a
// cookie reply) without roaming the peer's configured PathEndpoint
// (P2-05 section 10.1 items 1 and 6, OD-P205-09).
//
// MuxBind.ParseEndpoint never constructs a RelayEndpoint (SC-P205-08).
type RelayEndpoint struct {
	relayID    [RelayIDSize]byte
	peerPubKey [KeySize]byte
	synthetic  netip.AddrPort
}

var _ conn.Endpoint = (*RelayEndpoint)(nil)

// NewRelayEndpoint validates and constructs a RelayEndpoint carrying relayID,
// peerPubKey, and a synthetic numeric address within 100::/64 (OD-P205-09).
func NewRelayEndpoint(relayID [RelayIDSize]byte, peerPubKey [KeySize]byte, synthetic netip.AddrPort) (*RelayEndpoint, error) {
	if relayID == ([RelayIDSize]byte{}) || peerPubKey == ([KeySize]byte{}) {
		return nil, ErrInvalidRelayEndpoint
	}
	if !isStrictSyntheticAddrPort(synthetic) {
		return nil, ErrInvalidRelayEndpoint
	}
	return &RelayEndpoint{
		relayID:    relayID,
		peerPubKey: peerPubKey,
		synthetic:  synthetic,
	}, nil
}

// RelayID returns the 16-byte relay identifier, or zeroes for a nil receiver.
func (e *RelayEndpoint) RelayID() [RelayIDSize]byte {
	if e == nil {
		return [RelayIDSize]byte{}
	}
	return e.relayID
}

// PeerPubKey returns the peer's 32-byte WireGuard public key, or zeroes for a nil receiver.
func (e *RelayEndpoint) PeerPubKey() [KeySize]byte {
	if e == nil {
		return [KeySize]byte{}
	}
	return e.peerPubKey
}

// ClearSrc is a no-op so relay identity and synthetic address remain intact.
func (*RelayEndpoint) ClearSrc() {}

// SrcToString always returns the empty string because relayed endpoints carry
// no local UDP source address.
func (*RelayEndpoint) SrcToString() string { return "" }

// SrcIP always returns an invalid netip.Addr.
func (*RelayEndpoint) SrcIP() netip.Addr { return netip.Addr{} }

// DstToString returns the synthetic 100::/64 numeric address for wireguard-go
// UAPI readback (OD-P205-09). Callers must not display it as a peer address.
func (e *RelayEndpoint) DstToString() string {
	if e == nil || !e.synthetic.IsValid() {
		return ""
	}
	return e.synthetic.String()
}

// DstToBytes returns a fresh 48-byte key (relayID || peerPubKey), unique per
// (relay, peer) and disjoint in length from real IPv4 (6 B) and IPv6 (18 B)
// UDP endpoints as well as PathEndpoint (33 B).
func (e *RelayEndpoint) DstToBytes() []byte {
	if e == nil {
		return nil
	}
	out := make([]byte, RelayIDSize+KeySize)
	copy(out[:RelayIDSize], e.relayID[:])
	copy(out[RelayIDSize:], e.peerPubKey[:])
	return out
}

// DstIP returns the synthetic 100::/64 address so cookie rate limiting does
// not collapse unrelated peers into one bucket (OD-P205-09).
func (e *RelayEndpoint) DstIP() netip.Addr {
	if e == nil {
		return netip.Addr{}
	}
	return e.synthetic.Addr()
}

// String redacts the relay ID, peer key, and synthetic address (AB-21).
func (*RelayEndpoint) String() string { return diag.Redacted }

// GoString redacts the relay ID, peer key, and synthetic address (AB-21).
func (*RelayEndpoint) GoString() string { return diag.Redacted }

// Format redacts the RelayEndpoint across all fmt verbs (AB-21).
func (*RelayEndpoint) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, diag.Redacted) }

// MarshalText redacts the RelayEndpoint from text serialization (AB-21).
func (*RelayEndpoint) MarshalText() ([]byte, error) { return []byte(diag.Redacted), nil }

// LogValue redacts the RelayEndpoint from slog output (AB-21).
func (*RelayEndpoint) LogValue() slog.Value { return slog.StringValue(diag.Redacted) }
