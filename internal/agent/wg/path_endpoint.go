package wg

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"sync/atomic"

	"github.com/zed378/zedhub/internal/diag"
	"golang.zx2c4.com/wireguard/conn"
)

const (
	// syntheticPathPort is the fixed port for [100::n]:1 peer path addresses
	// (P2-05 section 10.1 item 6).
	syntheticPathPort uint16 = 1

	// pathDstBytesTag distinguishes PathEndpoint.DstToBytes (33 B) from real
	// UDP endpoints (6 B / 18 B) and RelayEndpoint (48 B).
	pathDstBytesTag byte = 0x01
)

// syntheticPathPrefix is the RFC 6666 discard-only IPv6 prefix reserved for
// peer path endpoints inside wireguard-go (P2-05 section 10.1 item 6).
var syntheticPathPrefix = netip.MustParsePrefix("100::/64")

var (
	// ErrNoPeerPath reports an outbound send for a peer whose selected path is PathNone.
	ErrNoPeerPath = errors.New("wg: peer has no selected path")
	// ErrUnknownPeerPath reports an unregistered or disallowed synthetic 100::/64 path endpoint.
	ErrUnknownPeerPath = errors.New("wg: unknown peer path")
	// ErrInvalidPathChoice reports an invalid peer key or PathChoice value.
	ErrInvalidPathChoice = errors.New("wg: invalid peer path choice")
	// ErrTooManyPeerPaths reports that the active peer path registry reached its limit.
	ErrTooManyPeerPaths = errors.New("wg: peer path registry limit reached")
)

// PathKind identifies the transport currently selected for a registered peer.
type PathKind uint8

const (
	// PathNone refuses outbound packets without fallback (fail closed).
	PathNone PathKind = iota
	// PathDirect sends outbound packets over the inner UDP bind to Direct.
	PathDirect
	// PathRelay sends outbound packets through the registered RelaySender for RelayID.
	PathRelay
)

// PathChoice describes the immutable transport choice for a registered peer.
type PathChoice struct {
	Kind    PathKind
	Direct  netip.AddrPort
	RelayID [RelayIDSize]byte
}

// RelaySender submits one outbound WireGuard ciphertext packet for
// (relayID, peerKey). Implementations must NOT retain packet after returning
// and must not block waiting on network I/O.
type RelaySender func(relayID [RelayIDSize]byte, peerKey [KeySize]byte, packet []byte) error

// resolvedPath holds an immutable PathChoice together with the pre-parsed
// inner endpoint for PathDirect so Send never parses per packet.
type resolvedPath struct {
	choice   PathChoice
	directEP conn.Endpoint
}

// PathEndpoint is the single stable conn.Endpoint held by wireguard-go for a
// registered peer. MuxBind.Send reads its atomic resolvedPath without holding
// locks so inbound packets cannot change the selected path (P2-05 section 10.1
// item 6, ADR-170).
type PathEndpoint struct {
	owner     *MuxBind
	peerKey   [KeySize]byte
	synthetic netip.AddrPort
	current   atomic.Pointer[resolvedPath]
}

var _ conn.Endpoint = (*PathEndpoint)(nil)

func newPathEndpoint(owner *MuxBind, peerKey [KeySize]byte, synthetic netip.AddrPort) *PathEndpoint {
	ep := &PathEndpoint{
		owner:     owner,
		peerKey:   peerKey,
		synthetic: synthetic,
	}
	ep.current.Store(&resolvedPath{choice: PathChoice{Kind: PathNone}})
	return ep
}

// ClearSrc is a no-op so the selected path and synthetic address are preserved.
func (*PathEndpoint) ClearSrc() {}

// SrcToString always returns the empty string.
func (*PathEndpoint) SrcToString() string { return "" }

// SrcIP always returns an invalid netip.Addr.
func (*PathEndpoint) SrcIP() netip.Addr { return netip.Addr{} }

// DstToString returns the synthetic [100::n]:1 address for wireguard-go UAPI
// readback (OD-P205-09). Callers must not display it as a peer address.
func (e *PathEndpoint) DstToString() string {
	if e == nil || !e.synthetic.IsValid() {
		return ""
	}
	return e.synthetic.String()
}

// DstToBytes returns a fresh 33-byte key (0x01 || peerKey), unique per peer
// and disjoint in length from real UDP endpoints (6 B / 18 B) and
// RelayEndpoint (48 B).
func (e *PathEndpoint) DstToBytes() []byte {
	if e == nil {
		return nil
	}
	out := make([]byte, 1+KeySize)
	out[0] = pathDstBytesTag
	copy(out[1:], e.peerKey[:])
	return out
}

// DstIP returns the synthetic 100::/64 address so cookie rate limiting keeps
// registered peers in separate buckets (OD-P205-09).
func (e *PathEndpoint) DstIP() netip.Addr {
	if e == nil {
		return netip.Addr{}
	}
	return e.synthetic.Addr()
}

// String redacts the peer key, path choice, and synthetic address (AB-21).
func (*PathEndpoint) String() string { return diag.Redacted }

// GoString redacts the peer key, path choice, and synthetic address (AB-21).
func (*PathEndpoint) GoString() string { return diag.Redacted }

// Format redacts the PathEndpoint across all fmt verbs (AB-21).
func (*PathEndpoint) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, diag.Redacted) }

// MarshalText redacts the PathEndpoint from text serialization (AB-21).
func (*PathEndpoint) MarshalText() ([]byte, error) { return []byte(diag.Redacted), nil }

// LogValue redacts the PathEndpoint from slog output (AB-21).
func (*PathEndpoint) LogValue() slog.Value { return slog.StringValue(diag.Redacted) }

func syntheticAddrForSlot(slot uint64) netip.AddrPort {
	var raw [16]byte
	// 0x0100 in the first 16 bits forms 100::/64 (RFC 6666 discard-only).
	raw[0] = 0x01
	binary.BigEndian.PutUint64(raw[8:], slot)
	return netip.AddrPortFrom(netip.AddrFrom16(raw), syntheticPathPort)
}

func isSyntheticPathAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	// Strip IPv4-mapped wrapper and zone so neither can bypass the 100::/64 check
	// (Prefix.Contains returns false when an address carries a zone).
	clean := addr.Unmap().WithZone("")
	return syntheticPathPrefix.Contains(clean)
}

func isStrictSyntheticAddrPort(ap netip.AddrPort) bool {
	if !ap.IsValid() || ap.Port() == 0 {
		return false
	}
	addr := ap.Addr()
	if addr.Zone() != "" || addr.Is4In6() {
		return false
	}
	return syntheticPathPrefix.Contains(addr)
}
