package ping

import (
	"errors"
	"fmt"
	"net/netip"
	"testing"
)

// ADR-043 / AB-04 / AB-11: the last two echo-header bytes must exist even
// for zero-valued IDs/sequences; maximum values must not be treated as sentinels.
func TestAB04_AB11_ReplyHeaderBoundaries(t *testing.T) {
	for _, family := range []struct {
		name   string
		source netip.Addr
		typ    byte
	}{
		{"ipv4", netip.MustParseAddr("100.64.0.2"), 0},
		{"ipv6", netip.MustParseAddr("fd00::2"), 129},
	} {
		for _, tuple := range []struct{ id, sequence uint16 }{{0, 0}, {0, 65535}, {65535, 0}, {65535, 65535}} {
			for length := 0; length <= 8; length++ {
				t.Run(fmt.Sprintf("%s/id=%d/seq=%d/bytes=%d", family.name, tuple.id, tuple.sequence, length), func(t *testing.T) {
					packet := echoMessage(family.typ, tuple.id, tuple.sequence, nil)[:length]
					if family.source.Is4() {
						packet = ipv4Packet(family.source, packet)
					}
					reply, err := ParseReply(family.source, packet)
					if length < 8 {
						if !errors.Is(err, ErrProbeFailed) || reply.Payload != nil {
							t.Fatal("truncated echo header was accepted or retained payload")
						}
						return
					}
					if err != nil || !matches(reply, family.source, tuple.id, tuple.sequence, nil) {
						t.Fatalf("complete boundary tuple did not match: %v", err)
					}
				})
			}
		}
	}
}
