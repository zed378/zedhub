package ipam

import (
	"bytes"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

type interruptedULAReader struct {
	calls int
	buf   []byte
}

func (r *interruptedULAReader) Read(p []byte) (int, error) {
	r.calls++
	r.buf = p
	if r.calls == 1 {
		copy(p, []byte{0x11, 0x22, 0x33, 0x44, 0x55})
		return len(p), nil
	}
	copy(p, []byte{0xaa, 0xbb})
	return 2, errors.New("synthetic entropy failure")
}

func TestAB05_AB21_ULACollisionThenEntropyFailure(t *testing.T) {
	// ADR-031 / AB-21: a failed retry cannot return the prior colliding prefix
	// or leave partial random bytes in the reader-visible scratch buffer.
	r := &interruptedULAReader{}
	existing := []string{"fd11:2233:4455::/48"}
	prefix, err := GenerateULA48FromReader(r, existing)
	if prefix != "" || !errors.Is(err, store.ErrStorage) {
		t.Fatal("interrupted collision retry returned a prefix or lost storage category")
	}
	if r.calls != 2 || len(r.buf) != 5 || !bytes.Equal(r.buf, make([]byte, 5)) {
		t.Fatal("interrupted collision retry retained random bytes or read again")
	}
	if !slices.Equal(existing, []string{"fd11:2233:4455::/48"}) {
		t.Fatal("failed ULA generation changed existing ownership")
	}
}

func TestAB03_IPv4ExhaustionPreservesAllocationInputs(t *testing.T) {
	// ADR-031 / P1-04: exhausting IPv4 must not consume a free IPv6 address
	// or change retained allocations; retry can use only genuinely free space.
	used4 := make([][4]byte, 62)
	for i := range used4 {
		used4[i] = [4]byte{100, 64, 5, byte(i + 1)}
	}
	used6 := [][16]byte{netip.MustParseAddr("fd12:3456:789a::1:0").As16()}
	before4, before6 := slices.Clone(used4), slices.Clone(used6)
	ip4, ip6, err := AllocateLowestFree("100.64.5.0/26", "fd12:3456:789a::/48", used4, used6)
	if !errors.Is(err, store.ErrPoolExhausted) || ip4 != [4]byte{} || ip6 != [16]byte{} {
		t.Fatal("exhausted pool returned partial authority or lost exhaustion category")
	}
	if !slices.Equal(used4, before4) || !slices.Equal(used6, before6) {
		t.Fatal("exhausted allocation changed retained ownership")
	}
	// This control supplies a different ownership fixture, without releasing a
	// retained address in the exhausted fixture (ADR-031).
	ip4, ip6, err = AllocateLowestFree("100.64.5.0/26", "fd12:3456:789a::/48", used4[1:], used6)
	if err != nil || ip4 != before4[0] || ip6 != netip.MustParseAddr("fd12:3456:789a::1:1").As16() {
		t.Fatal("failed allocation consumed the next free address")
	}
}
