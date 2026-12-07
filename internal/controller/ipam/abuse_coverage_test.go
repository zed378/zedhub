package ipam

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

func TestAB03_AB21_InvalidIPv6CannotReturnPartialAllocation(t *testing.T) {
	// ADR-079 / AB-03: invalid pools cannot produce an address pair, including
	// a usable IPv4 result when validation of the IPv6 pool fails.
	for _, prefix := range []string{"", "synthetic-prefix-marker", "fc12:3456:789a::/48", "2001:db8::/48", "fd12:3456:789a::/64", "fd12:3456:789a::1/48", "::ffff:192.0.2.0/120", " fd12:3456:789a::/48"} {
		ip4, ip6, err := AllocateLowestFree("100.64.5.0/26", prefix, nil, nil)
		if !errors.Is(err, ErrInvalidIPv6Prefix) || !errors.Is(err, store.ErrInvalidInput) {
			t.Fatal("invalid IPv6 pool did not return fixed validation categories")
		}
		if ip4 != [4]byte{} || ip6 != [16]byte{} {
			t.Fatal("invalid IPv6 pool returned a partial allocation")
		}
		if prefix != "" && strings.Contains(err.Error(), prefix) {
			t.Fatal("allocation error disclosed rejected input")
		}
	}
	if _, _, err := AllocateLowestFree("100.64.5.0/26", "fd12:3456:789a::/48", nil, nil); err != nil {
		t.Fatal("valid pool control failed")
	}
}

type failingEntropyReader struct{}

func (failingEntropyReader) Read([]byte) (int, error) {
	return 0, errors.New("synthetic-entropy-error-marker")
}

func TestAB05_AB21_ULAFailureIsBoundedAndRedacted(t *testing.T) {
	for _, reader := range []io.Reader{bytes.NewReader([]byte{1, 2, 3, 4}), failingEntropyReader{}} {
		prefix, err := GenerateULA48FromReader(reader, nil)
		if prefix != "" || !errors.Is(err, store.ErrStorage) {
			t.Fatal("entropy failure produced a prefix or lost storage category")
		}
		if strings.Contains(err.Error(), "synthetic-entropy-error-marker") {
			t.Fatal("entropy error disclosed reader diagnostics")
		}
	}
	// ADR-031 / AB-05: collisions exhaust a fixed retry budget rather than
	// spinning forever or returning an already owned ULA prefix.
	reader := bytes.NewReader(bytes.Repeat([]byte{0x11, 0x22, 0x33, 0x44, 0x55}, maxULAGenerationAttempts+1))
	prefix, err := GenerateULA48FromReader(reader, []string{"fd11:2233:4455::/48"})
	if prefix != "" || !errors.Is(err, store.ErrConflict) || reader.Len() != 5 {
		t.Fatal("collision exhaustion did not stop at the retry bound")
	}
}
