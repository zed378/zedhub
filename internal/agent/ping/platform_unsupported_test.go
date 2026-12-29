//go:build !linux && !windows

package ping

import (
	"context"
	"net/netip"
	"testing"
)

func TestAB10_UnsupportedPlatformProbeRefuses(t *testing.T) {
	if got := ErrUnsupported.Error(); got != "echo probe is unsupported on this platform" {
		t.Fatalf("platform refusal = %q", got)
	}
	// ADR-033 builds must never substitute unbound host routing for P1 probes.
	for _, address := range []string{"100.64.0.2", "fd00::2"} {
		t.Run(address, func(t *testing.T) {
			target := netip.MustParseAddr(address)
			conn, err := openPacketConn(context.Background(), "zhlab-u409", target)
			if conn != nil || err != ErrUnsupported {
				t.Fatalf("openPacketConn() = %v, %v; want nil, ErrUnsupported", conn, err)
			}
			for _, count := range []uint32{MinCount, MaxCount} {
				results, err := ProbeOnInterface(context.Background(), "zhlab-u409", target, count, MinTimeout)
				if results != nil || err != ErrUnsupported {
					t.Fatalf("ProbeOnInterface(count=%d) = %v, %v; want nil, ErrUnsupported", count, results, err)
				}
			}
		})
	}
}
