package wg

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/diag"
	"golang.zx2c4.com/wireguard/conn"
)

func TestRelayEndpointContractAndRedaction(t *testing.T) {
	relayA := [RelayIDSize]byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x01}
	relayB := [RelayIDSize]byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x02}
	peerA := [KeySize]byte{0xaa, 0xbb, 0xcc, 0xdd, 0x01}
	peerB := [KeySize]byte{0xaa, 0xbb, 0xcc, 0xdd, 0x02}
	synA := netip.MustParseAddrPort("[100::1]:1")
	synB := netip.MustParseAddrPort("[100::2]:1")

	epAA, err := NewRelayEndpoint(relayA, peerA, synA)
	if err != nil {
		t.Fatalf("NewRelayEndpoint(AA): %v", err)
	}
	var _ conn.Endpoint = epAA

	epAB, err := NewRelayEndpoint(relayA, peerB, synB)
	if err != nil {
		t.Fatalf("NewRelayEndpoint(AB): %v", err)
	}
	epBA, err := NewRelayEndpoint(relayB, peerA, synA)
	if err != nil {
		t.Fatalf("NewRelayEndpoint(BA): %v", err)
	}
	epAA2, err := NewRelayEndpoint(relayA, peerA, synA)
	if err != nil {
		t.Fatalf("NewRelayEndpoint(AA2): %v", err)
	}

	if epAA.RelayID() != relayA || epAA.PeerPubKey() != peerA {
		t.Fatalf("getters returned unexpected identifiers")
	}
	if epAA.DstToString() != synA.String() {
		t.Fatalf("DstToString = %q, want %q", epAA.DstToString(), synA.String())
	}
	if epAA.DstIP() != synA.Addr() {
		t.Fatalf("DstIP = %v, want %v", epAA.DstIP(), synA.Addr())
	}
	if epAA.SrcToString() != "" || epAA.SrcIP().IsValid() {
		t.Fatalf("SrcToString/SrcIP must be empty: %q / %v", epAA.SrcToString(), epAA.SrcIP())
	}

	// DstToBytes must be 48 bytes (relayID || peerPubKey), unique per (relay, peer),
	// and never equal to real IPv4 (6 B) or IPv6 (18 B) UDP endpoints.
	bAA := epAA.DstToBytes()
	bAA2 := epAA2.DstToBytes()
	bAB := epAB.DstToBytes()
	bBA := epBA.DstToBytes()
	if len(bAA) != RelayIDSize+KeySize {
		t.Fatalf("len(DstToBytes) = %d, want %d", len(bAA), RelayIDSize+KeySize)
	}
	if !bytes.Equal(bAA, bAA2) {
		t.Fatalf("DstToBytes not deterministic for equal (relay, peer)")
	}
	if bytes.Equal(bAA, bAB) || bytes.Equal(bAA, bBA) || bytes.Equal(bAB, bBA) {
		t.Fatalf("DstToBytes collided across distinct (relay, peer) pairs")
	}
	udpV4 := (&conn.StdNetEndpoint{AddrPort: netip.MustParseAddrPort("192.0.2.1:51820")}).DstToBytes()
	udpV6 := (&conn.StdNetEndpoint{AddrPort: netip.MustParseAddrPort("[2001:db8::1]:51820")}).DstToBytes()
	if bytes.Equal(bAA, udpV4) || bytes.Equal(bAA, udpV6) {
		t.Fatalf("RelayEndpoint DstToBytes matched a real UDP endpoint")
	}

	// Mutating returned DstToBytes slice must not mutate the endpoint.
	bAA[0] ^= 0xff
	if bytes.Equal(bAA, epAA.DstToBytes()) {
		t.Fatalf("DstToBytes aliased internal state")
	}

	// ClearSrc preserves relay, peer, and synthetic address.
	epAA.ClearSrc()
	if epAA.RelayID() != relayA || epAA.PeerPubKey() != peerA || epAA.DstToString() != synA.String() {
		t.Fatalf("ClearSrc altered RelayEndpoint identity or destination")
	}

	// String-like outputs must redact relay ID, peer key, and synthetic address (AB-21).
	relayHex := hex.EncodeToString(relayA[:8])
	peerHex := hex.EncodeToString(peerA[:4])
	checkRedacted := func(label, out string) {
		t.Helper()
		if out != diag.Redacted {
			t.Errorf("%s = %q, want %q", label, out, diag.Redacted)
		}
		if strings.Contains(out, "100::") || strings.Contains(out, relayHex) || strings.Contains(out, peerHex) {
			t.Errorf("%s leaked identifier or address: %q", label, out)
		}
	}
	checkRedacted("String()", epAA.String())
	checkRedacted("GoString()", epAA.GoString())
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x"} {
		checkRedacted("fmt "+verb, fmt.Sprintf(verb, epAA))
	}
	txt, err := epAA.MarshalText()
	if err != nil {
		t.Fatalf("MarshalText: %v", err)
	}
	checkRedacted("MarshalText()", string(txt))
	checkRedacted("LogValue()", epAA.LogValue().String())
	var logBuf bytes.Buffer
	slog.New(slog.NewTextHandler(&logBuf, nil)).Info("ep", "endpoint", epAA)
	if strings.Contains(logBuf.String(), "100::") || strings.Contains(logBuf.String(), relayHex) || strings.Contains(logBuf.String(), peerHex) {
		t.Errorf("slog output leaked identifier or address: %q", logBuf.String())
	}
}

func TestNewRelayEndpointRefusals(t *testing.T) {
	validRelay := [RelayIDSize]byte{1}
	validPeer := [KeySize]byte{2}
	validSyn := netip.MustParseAddrPort("[100::1]:1")

	cases := map[string]struct {
		relay [RelayIDSize]byte
		peer  [KeySize]byte
		syn   netip.AddrPort
	}{
		"zero relay":     {peer: validPeer, syn: validSyn},
		"zero peer":      {relay: validRelay, syn: validSyn},
		"invalid addr":   {relay: validRelay, peer: validPeer},
		"port zero":      {relay: validRelay, peer: validPeer, syn: netip.MustParseAddrPort("[100::1]:0")},
		"outside prefix": {relay: validRelay, peer: validPeer, syn: netip.MustParseAddrPort("192.0.2.1:1")},
		"zone id":        {relay: validRelay, peer: validPeer, syn: netip.MustParseAddrPort("[100::1%eth0]:1")},
		"v4 mapped":      {relay: validRelay, peer: validPeer, syn: netip.MustParseAddrPort("[::ffff:192.0.2.1]:1")},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			ep, err := NewRelayEndpoint(tc.relay, tc.peer, tc.syn)
			if ep != nil || !errors.Is(err, ErrInvalidRelayEndpoint) {
				t.Fatalf("NewRelayEndpoint(%s) = (%v, %v), want (nil, ErrInvalidRelayEndpoint)", name, ep, err)
			}
		})
	}
}

func TestRelayEndpointNilReceiver(t *testing.T) {
	var ep *RelayEndpoint
	ep.ClearSrc()
	if ep.RelayID() != ([RelayIDSize]byte{}) || ep.PeerPubKey() != ([KeySize]byte{}) {
		t.Fatal("nil RelayEndpoint returned non-zero IDs")
	}
	if ep.DstToString() != "" || ep.SrcToString() != "" || ep.DstIP().IsValid() || ep.SrcIP().IsValid() || ep.DstToBytes() != nil {
		t.Fatal("nil RelayEndpoint returned non-empty destination/source")
	}
	if ep.String() != diag.Redacted || ep.GoString() != diag.Redacted || ep.LogValue().String() != diag.Redacted {
		t.Fatal("nil RelayEndpoint did not redact string output")
	}
}
