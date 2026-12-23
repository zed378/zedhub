package wg

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/diag"
	"golang.zx2c4.com/wireguard/conn"
)

func TestPathEndpointContractAndRedaction(t *testing.T) {
	inner := newFakeBind(51820, 8)
	mux := NewMuxBind(inner)
	peerA := [KeySize]byte{0xde, 0xad, 0xbe, 0xef, 0x01}
	peerB := [KeySize]byte{0xde, 0xad, 0xbe, 0xef, 0x02}
	relayID := [RelayIDSize]byte{0x01, 0x02, 0x03, 0x04}

	apA, err := mux.RegisterPeerPath(peerA)
	if err != nil {
		t.Fatalf("RegisterPeerPath(A): %v", err)
	}
	apB, err := mux.RegisterPeerPath(peerB)
	if err != nil {
		t.Fatalf("RegisterPeerPath(B): %v", err)
	}
	if err := mux.SetPeerPath(peerA, PathChoice{Kind: PathRelay, RelayID: relayID}); err != nil {
		t.Fatalf("SetPeerPath: %v", err)
	}

	rawA, err := mux.ParseEndpoint(apA.String())
	if err != nil {
		t.Fatalf("ParseEndpoint(apA): %v", err)
	}
	epA, ok := rawA.(*PathEndpoint)
	if !ok {
		t.Fatalf("ParseEndpoint returned %T, want *PathEndpoint", rawA)
	}
	var _ conn.Endpoint = epA

	rawB, err := mux.ParseEndpoint(apB.String())
	if err != nil {
		t.Fatalf("ParseEndpoint(apB): %v", err)
	}
	epB := rawB.(*PathEndpoint)

	if epA.DstToString() != apA.String() {
		t.Fatalf("DstToString = %q, want %q", epA.DstToString(), apA.String())
	}
	if epA.DstIP() != apA.Addr() {
		t.Fatalf("DstIP = %v, want %v", epA.DstIP(), apA.Addr())
	}
	if epA.SrcToString() != "" || epA.SrcIP().IsValid() {
		t.Fatalf("SrcToString/SrcIP must be empty")
	}

	// DstToBytes must be unique per peer and distinct from both real UDP endpoints
	// and RelayEndpoint DstToBytes.
	bA := epA.DstToBytes()
	bB := epB.DstToBytes()
	if bytes.Equal(bA, bB) {
		t.Fatalf("PathEndpoint DstToBytes collided across peers")
	}
	udpV4 := (&conn.StdNetEndpoint{AddrPort: netip.MustParseAddrPort("192.0.2.1:51820")}).DstToBytes()
	udpV6 := (&conn.StdNetEndpoint{AddrPort: netip.MustParseAddrPort("[2001:db8::1]:51820")}).DstToBytes()
	rep, err := NewRelayEndpoint(relayID, peerA, apA)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(bA, udpV4) || bytes.Equal(bA, udpV6) || bytes.Equal(bA, rep.DstToBytes()) {
		t.Fatalf("PathEndpoint DstToBytes collided with UDP or RelayEndpoint")
	}
	bA[0] ^= 0xff
	if bytes.Equal(bA, epA.DstToBytes()) {
		t.Fatalf("DstToBytes aliased internal state")
	}

	// ClearSrc preserves the selected path choice and synthetic address.
	epA.ClearSrc()
	choice, ok := mux.PeerPath(peerA)
	if !ok || choice.Kind != PathRelay || choice.RelayID != relayID {
		t.Fatalf("ClearSrc altered peer path choice: (%+v, %v)", choice, ok)
	}
	if epA.DstToString() != apA.String() {
		t.Fatalf("ClearSrc altered synthetic address")
	}

	// String-like outputs must redact key, relay ID, and synthetic address (AB-21).
	peerHex := hex.EncodeToString(peerA[:4])
	relayHex := hex.EncodeToString(relayID[:4])
	checkRedacted := func(label, out string) {
		t.Helper()
		if out != diag.Redacted {
			t.Errorf("%s = %q, want %q", label, out, diag.Redacted)
		}
		if strings.Contains(out, "100::") || strings.Contains(out, peerHex) || strings.Contains(out, relayHex) {
			t.Errorf("%s leaked identifier or address: %q", label, out)
		}
	}
	checkRedacted("String()", epA.String())
	checkRedacted("GoString()", epA.GoString())
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x"} {
		checkRedacted("fmt "+verb, fmt.Sprintf(verb, epA))
	}
	txt, err := epA.MarshalText()
	if err != nil {
		t.Fatalf("MarshalText: %v", err)
	}
	checkRedacted("MarshalText()", string(txt))
	checkRedacted("LogValue()", epA.LogValue().String())
	var logBuf bytes.Buffer
	slog.New(slog.NewTextHandler(&logBuf, nil)).Info("ep", "endpoint", epA)
	if strings.Contains(logBuf.String(), "100::") || strings.Contains(logBuf.String(), peerHex) || strings.Contains(logBuf.String(), relayHex) {
		t.Errorf("slog output leaked identifier or address: %q", logBuf.String())
	}
}
