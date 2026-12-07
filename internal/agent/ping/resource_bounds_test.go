package ping

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"
)

// ADR-092 and AB-04: otherwise valid replies at MTU and MTU+1 distinguish
// packet size enforcement from ordinary malformed-packet rejection.
func TestAB04_ReplyPacketByteBoundary(t *testing.T) {
	for _, tc := range []struct {
		name         string
		source       netip.Addr
		family       Family
		payloadBytes int
	}{
		{"ipv4", netip.MustParseAddr("100.64.0.2"), IPv4, 1252},
		{"ipv6-raw", netip.MustParseAddr("fd00::2"), IPv6, 1272},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, extra := range []int{0, 1} {
				payload := bytes.Repeat([]byte("x"), tc.payloadBytes+extra)
				packet := echoMessage(129, 7, 8, payload)
				if tc.family == IPv4 {
					packet = ipv4Packet(tc.source, echoMessage(0, 7, 8, payload))
				}
				if len(packet) != 1280+extra {
					t.Fatal("fixture has incorrect packet length")
				}
				reply, err := ParseReply(tc.source, packet)
				if extra != 0 {
					if !errors.Is(err, ErrProbeFailed) || reply.Payload != nil {
						t.Fatalf("oversized valid reply retained payload or returned wrong error: %v", err)
					}
					continue
				}
				if err != nil {
					t.Fatal(err)
				}
				if reply.Source != tc.source || reply.Family != tc.family || reply.ID != 7 || reply.Sequence != 8 || !bytes.Equal(reply.Payload, payload) {
					t.Fatal("maximum reply changed source, tuple or payload")
				}
			}
		})
	}
}
