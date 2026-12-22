package filter

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/admission"
)

// TestAB04_LimitNFTVersionOutputByteBoundary verifies parseNFTVersion accepts a valid
// nftables 1.1.6 version line of exactly maxNFTVersionOutputBytes and rejects
// one byte more (ADR-100, AB-04).
func TestAB04_LimitNFTVersionOutputByteBoundary(t *testing.T) {
	const prefix = "nftables v" + supportedNFTVersion + " ("
	const suffix = ")\n"
	atLimit := []byte(prefix + strings.Repeat("a", maxNFTVersionOutputBytes-len(prefix)-len(suffix)) + suffix)
	if len(atLimit) != maxNFTVersionOutputBytes {
		t.Fatalf("fixture length = %d, want %d", len(atLimit), maxNFTVersionOutputBytes)
	}
	if err := parseNFTVersion(atLimit); err != nil {
		t.Fatalf("parseNFTVersion rejected valid output at maxNFTVersionOutputBytes: %v", err)
	}
	over := []byte(prefix + strings.Repeat("a", maxNFTVersionOutputBytes+1-len(prefix)-len(suffix)) + suffix)
	if err := parseNFTVersion(over); !errors.Is(err, ErrUnsupportedNFTVersion) {
		t.Fatalf("parseNFTVersion at maxNFTVersionOutputBytes+1 err = %v, want ErrUnsupportedNFTVersion", err)
	}
}

// TestAB04_LimitIdentifierByteBoundaries verifies ValidateTableName and
// ValidateInterfaceName accept exact limits and reject limit+1 (AB-04).
func TestAB04_LimitIdentifierByteBoundaries(t *testing.T) {
	if err := ValidateTableName(strings.Repeat("t", MaxTableNameBytes)); err != nil {
		t.Fatalf("ValidateTableName rejected MaxTableNameBytes: %v", err)
	}
	if err := ValidateTableName(strings.Repeat("t", MaxTableNameBytes+1)); !errors.Is(err, ErrInvalidIdentifier) {
		t.Fatalf("ValidateTableName accepted MaxTableNameBytes+1: %v", err)
	}
	if err := ValidateInterfaceName(strings.Repeat("i", MaxInterfaceNameBytes)); err != nil {
		t.Fatalf("ValidateInterfaceName rejected MaxInterfaceNameBytes: %v", err)
	}
	if err := ValidateInterfaceName(strings.Repeat("i", MaxInterfaceNameBytes+1)); !errors.Is(err, ErrInvalidIdentifier) {
		t.Fatalf("ValidateInterfaceName accepted MaxInterfaceNameBytes+1: %v", err)
	}
}

// TestAB04_LimitTableReadbackAndLimitedBufferByteBoundary verifies
// ParseAndVerifyTableJSON and limitedBuffer at exact MaxNFTReadbackBytes and
// MaxNFTReadbackBytes+1 (ADR-055, AB-04).
func TestAB04_LimitTableReadbackAndLimitedBufferByteBoundary(t *testing.T) {
	closed := readFixture(t, "closed")
	if len(closed) >= MaxNFTReadbackBytes {
		t.Fatalf("closed fixture (%d bytes) exceeds MaxNFTReadbackBytes (%d)", len(closed), MaxNFTReadbackBytes)
	}
	atLimit := append(bytes.Clone(closed), bytes.Repeat([]byte(" "), MaxNFTReadbackBytes-len(closed))...)
	if _, err := ParseAndVerifyTableJSON(atLimit, "zhlab-smoke", "zhlab-wg"); err != nil {
		t.Fatalf("ParseAndVerifyTableJSON rejected valid readback at MaxNFTReadbackBytes: %v", err)
	}
	over := append(bytes.Clone(atLimit), ' ')
	if _, err := ParseAndVerifyTableJSON(over, "zhlab-smoke", "zhlab-wg"); !errors.Is(err, ErrReadbackMismatch) {
		t.Fatalf("ParseAndVerifyTableJSON accepted valid readback at MaxNFTReadbackBytes+1: %v", err)
	}

	var exact limitedBuffer
	exact.limit = MaxNFTReadbackBytes
	if _, err := exact.Write(make([]byte, MaxNFTReadbackBytes)); err != nil || exact.overflow {
		t.Fatalf("limitedBuffer overflowed at exact limit: overflow=%t err=%v", exact.overflow, err)
	}
	if _, err := exact.Write([]byte{'x'}); err != nil || !exact.overflow {
		t.Fatalf("limitedBuffer did not flag overflow at limit+1: overflow=%t err=%v", exact.overflow, err)
	}
}

// TestAB04_LimitDecodeUniqueDepthBoundary checks the hardcoded depth > 64 guard in
// decodeUnique (canonical.go:147). Because depth starts at 0, 65 nested arrays
// are accepted and 66 are rejected (AB-04).
func TestAB04_LimitDecodeUniqueDepthBoundary(t *testing.T) {
	const maxDepth = 64
	nested := func(n int) []byte {
		return []byte(strings.Repeat("[", n) + strings.Repeat("]", n))
	}
	dOK := json.NewDecoder(bytes.NewReader(nested(maxDepth + 1)))
	dOK.UseNumber()
	if _, err := decodeUnique(dOK, 0); err != nil {
		t.Fatalf("decodeUnique rejected %d nested containers: %v", maxDepth+1, err)
	}
	dOver := json.NewDecoder(bytes.NewReader(nested(maxDepth + 2)))
	dOver.UseNumber()
	if _, err := decodeUnique(dOver, 0); !errors.Is(err, ErrReadbackMismatch) {
		t.Fatalf("decodeUnique accepted %d nested containers: %v", maxDepth+2, err)
	}
}

// TestAB04_LimitRenderReplaceSetsPeerCountBoundary verifies the hardcoded 49-peer
// limit in RenderReplaceSets (plan.go:255) at 49 accepted and 50 rejected (ADR-046, AB-04).
func TestAB04_LimitRenderReplaceSetsPeerCountBoundary(t *testing.T) {
	const maxPeers = 49
	peers := make([]netip.Addr, maxPeers)
	for i := range peers {
		peers[i] = netip.AddrFrom4([4]byte{100, 64, 0, byte(i + 1)})
	}
	if _, err := RenderReplaceSets("zhlab-unit", admission.FilterPolicy{Peer4: peers}); err != nil {
		t.Fatalf("RenderReplaceSets rejected %d peers: %v", maxPeers, err)
	}
	peers = append(peers, netip.AddrFrom4([4]byte{100, 64, 0, byte(maxPeers + 1)}))
	if _, err := RenderReplaceSets("zhlab-unit", admission.FilterPolicy{Peer4: peers}); !errors.Is(err, ErrTransactionFailed) {
		t.Fatalf("RenderReplaceSets accepted %d peers: %v", maxPeers+1, err)
	}
}
