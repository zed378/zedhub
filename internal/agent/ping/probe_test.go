package ping

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"
)

func TestValidateOptions(t *testing.T) {
	tests := []struct {
		name    string
		count   uint32
		timeout time.Duration
		valid   bool
	}{
		{"minimum", 1, 100 * time.Millisecond, true},
		{"maximum", 20, 10 * time.Second, true},
		{"zero count", 0, time.Second, false},
		{"excess count", 21, time.Second, false},
		{"short timeout", 1, 99 * time.Millisecond, false},
		{"long timeout", 1, 10*time.Second + time.Millisecond, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := ValidateOptions(tt.count, tt.timeout); (err == nil) != tt.valid {
				t.Fatalf("ValidateOptions(%d, %s) error = %v, valid = %v", tt.count, tt.timeout, err, tt.valid)
			}
		})
	}
}

func TestParseReplyAndMatch(t *testing.T) {
	payload := []byte("synthetic-echo-payload")
	tests := []struct {
		name   string
		source netip.Addr
		packet []byte
		want   Reply
	}{
		{
			name:   "IPv4 raw packet",
			source: netip.MustParseAddr("100.64.0.2"),
			packet: ipv4Packet(netip.MustParseAddr("100.64.0.2"), echoMessage(0, 0x1234, 7, payload)),
			want:   Reply{Source: netip.MustParseAddr("100.64.0.2"), Family: IPv4, ID: 0x1234, Sequence: 7, Payload: payload},
		},
		{
			name:   "IPv6 raw ICMP payload",
			source: netip.MustParseAddr("fd00::2"),
			packet: echoMessage(129, 0x1234, 8, payload),
			want:   Reply{Source: netip.MustParseAddr("fd00::2"), Family: IPv6, ID: 0x1234, Sequence: 8, Payload: payload},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseReply(tt.source, tt.packet)
			if err != nil {
				t.Fatalf("ParseReply() error = %v", err)
			}
			if got.Source != tt.want.Source || got.Family != tt.want.Family || got.ID != tt.want.ID || got.Sequence != tt.want.Sequence || string(got.Payload) != string(tt.want.Payload) {
				t.Fatalf("ParseReply() = %+v, want %+v", got, tt.want)
			}
			if !matches(got, tt.source, tt.want.ID, tt.want.Sequence, payload) {
				t.Fatal("matching reply rejected")
			}
		})
	}
}

func TestParseReplyRejectsMalformedOrNonEcho(t *testing.T) {
	source4 := netip.MustParseAddr("100.64.0.2")
	source6 := netip.MustParseAddr("fd00::2")
	valid4 := ipv4Packet(source4, echoMessage(0, 1, 2, []byte("x")))
	valid6 := echoMessage(129, 1, 2, []byte("x"))
	tests := []struct {
		name   string
		source netip.Addr
		packet []byte
	}{
		{"empty", source4, nil},
		{"truncated IPv4", source4, valid4[:19]},
		{"IPv4 non-echo", source4, ipv4Packet(source4, echoMessage(3, 1, 2, []byte("x")))},
		{"IPv4 wrong source in header", source4, ipv4Packet(netip.MustParseAddr("100.64.0.3"), echoMessage(0, 1, 2, []byte("x")))},
		{"IPv4 fragment", source4, ipv4Fragment(valid4)},
		{"IPv6 non-echo", source6, echoMessage(128, 1, 2, []byte("x"))},
		{"IPv6 truncated", source6, valid6[:7]},
		{"IPv4 source family mismatch", source6, valid4},
		{"IPv6 source family mismatch", source4, valid6},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ParseReply(tt.source, tt.packet); err == nil {
				t.Fatal("ParseReply() accepted invalid reply")
			}
		})
	}
	oversized := make([]byte, maxReplyPacketBytes+1)
	if _, err := ParseReply(source6, oversized); err == nil {
		t.Fatal("ParseReply() accepted oversized packet")
	}
}

func TestReplyMatchingRequiresExactSourceTupleAndPayload(t *testing.T) {
	peer := netip.MustParseAddr("100.64.0.2")
	reply := Reply{Source: peer, Family: IPv4, ID: 11, Sequence: 12, Payload: []byte("nonce")}
	if !matches(reply, peer, 11, 12, []byte("nonce")) {
		t.Fatal("exact reply did not match")
	}
	for name, got := range map[string]struct {
		reply  Reply
		source netip.Addr
	}{
		"wrong source":     {Reply{Source: netip.MustParseAddr("100.64.0.3"), Family: IPv4, ID: 11, Sequence: 12, Payload: []byte("nonce")}, peer},
		"wrong identifier": {Reply{Source: peer, Family: IPv4, ID: 10, Sequence: 12, Payload: []byte("nonce")}, peer},
		"wrong sequence":   {Reply{Source: peer, Family: IPv4, ID: 11, Sequence: 13, Payload: []byte("nonce")}, peer},
		"wrong payload":    {Reply{Source: peer, Family: IPv4, ID: 11, Sequence: 12, Payload: []byte("other")}, peer},
		"wrong family":     {Reply{Source: peer, Family: IPv6, ID: 11, Sequence: 12, Payload: []byte("nonce")}, peer},
	} {
		t.Run(name, func(t *testing.T) {
			if matches(got.reply, got.source, 11, 12, []byte("nonce")) {
				t.Fatal("mismatched reply accepted")
			}
		})
	}
}

func TestProbeCancellationInterruptsRead(t *testing.T) {
	target := netip.MustParseAddr("100.64.0.2")
	conn := &blockingPacketConn{deadline: make(chan struct{}), reading: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		_, err := probeWithConn(ctx, target, 1, time.Second, conn)
		result <- err
	}()
	select {
	case <-conn.reading:
	case <-time.After(time.Second):
		cancel()
		t.Fatal("probe did not enter packet read")
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("probe error = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("probe did not stop after cancellation")
	}
}

func FuzzParseReply(f *testing.F) {
	source4 := netip.MustParseAddr("100.64.0.2")
	source6 := netip.MustParseAddr("fd00::2")
	f.Add(source4.String(), ipv4Packet(source4, echoMessage(0, 1, 2, []byte("seed"))))
	f.Add(source6.String(), echoMessage(129, 1, 2, []byte("seed")))
	f.Add("invalid", []byte{})
	f.Fuzz(func(t *testing.T, sourceText string, packet []byte) {
		if len(sourceText) > 128 || len(packet) > maxReplyPacketBytes {
			return
		}
		source, err := netip.ParseAddr(sourceText)
		if err != nil {
			return
		}
		_, _ = ParseReply(source, packet)
	})
}

type blockingPacketConn struct {
	deadline chan struct{}
	reading  chan struct{}
	once     sync.Once
	readOnce sync.Once
}

func (c *blockingPacketConn) SetDeadline(deadline time.Time) error {
	if !deadline.After(time.Now()) {
		c.once.Do(func() { close(c.deadline) })
	}
	return nil
}
func (c *blockingPacketConn) WriteTo(packet []byte, _ net.Addr) (int, error) {
	return len(packet), nil
}
func (c *blockingPacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	c.readOnce.Do(func() { close(c.reading) })
	<-c.deadline
	return 0, nil, os.ErrDeadlineExceeded
}
func (*blockingPacketConn) Close() error { return nil }

func ipv4Packet(source netip.Addr, icmp []byte) []byte {
	packet := make([]byte, 20+len(icmp))
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	packet[8] = 64
	packet[9] = 1
	copy(packet[12:16], source.AsSlice())
	copy(packet[20:], icmp)
	return packet
}

func ipv4Fragment(packet []byte) []byte {
	packet = append([]byte(nil), packet...)
	binary.BigEndian.PutUint16(packet[6:8], 0x2000)
	return packet
}

func echoMessage(typ byte, id, sequence uint16, payload []byte) []byte {
	packet := make([]byte, 8+len(payload))
	packet[0] = typ
	binary.BigEndian.PutUint16(packet[4:6], id)
	binary.BigEndian.PutUint16(packet[6:8], sequence)
	copy(packet[8:], payload)
	return packet
}
