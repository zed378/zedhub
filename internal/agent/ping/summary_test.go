package ping

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestSummarize(t *testing.T) {
	for _, tt := range []struct {
		name    string
		results []Result
		want    Summary
	}{
		{name: "empty"},
		{name: "all lost", results: []Result{{Status: StatusTimeout}}, want: Summary{Transmitted: 1}},
		{name: "matched only", results: []Result{
			{Status: StatusOK, RTT: 1500 * time.Microsecond},
			{Status: StatusTimeout, RTT: time.Second},
			{Status: StatusOK, RTT: 2500 * time.Microsecond},
			{Status: StatusOK, RTT: 5 * time.Millisecond},
		}, want: Summary{Transmitted: 4, Received: 3, RTTMinMs: 1.5, RTTAvgMs: 3, RTTMaxMs: 5}},
		{name: "zero RTT reply", results: []Result{{Status: StatusOK}, {Status: StatusOK, RTT: time.Millisecond}}, want: Summary{Transmitted: 2, Received: 2, RTTMinMs: 0, RTTAvgMs: 0.5, RTTMaxMs: 1}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := Summarize(tt.results); got != tt.want {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestSelectTarget(t *testing.T) {
	v4, v6 := netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr("fd00::2")
	for _, family := range []Family{0, IPv4, IPv6} {
		want := v4
		if family == IPv6 {
			want = v6
		}
		got, err := SelectTarget([]netip.Addr{v6, v4}, family)
		if err != nil || got != want {
			t.Fatalf("family %d: got %v, %v", family, got, err)
		}
	}
}

func TestAB03_SelectTargetNoFamilyFallback(t *testing.T) {
	v4, v6 := netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr("fd00::2")
	for _, tt := range []struct {
		addresses []netip.Addr
		family    Family
	}{
		{nil, IPv4}, {[]netip.Addr{v6}, 0}, {[]netip.Addr{v6}, IPv4}, {[]netip.Addr{v4}, IPv6},
		{[]netip.Addr{v4, v6}, Family(7)},
		{[]netip.Addr{netip.MustParseAddr("::ffff:100.64.0.2")}, IPv4},
		{[]netip.Addr{netip.MustParseAddr("fd00::2%eth0")}, IPv6},
		{[]netip.Addr{{}, netip.MustParseAddr("224.0.0.1"), netip.MustParseAddr("0.0.0.0")}, IPv4},
	} {
		got, err := SelectTarget(tt.addresses, tt.family)
		if err == nil || got.IsValid() {
			t.Fatalf("invalid selection: %v, %v", got, err)
		}
	}
}

func TestAB21_ParseFamilySafeErrors(t *testing.T) {
	for _, tt := range []struct {
		text string
		want Family
	}{{"", IPv4}, {"ipv4", IPv4}, {"ipv6", IPv6}} {
		got, err := ParseFamily(tt.text)
		if err != nil || got != tt.want {
			t.Fatalf("family %q: %v, %v", tt.text, got, err)
		}
	}
	for _, input := range []string{"IPv4", " ipv6", "ipv6\x00", strings.Repeat("SYNTHETIC_SECRET", 1000)} {
		_, err := ParseFamily(input)
		if !errors.Is(err, ErrInvalidOptions) || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
			t.Fatal("unsafe family accepted or disclosed")
		}
	}
}

func FuzzParseFamily(f *testing.F) {
	f.Add("")
	f.Add("ipv4")
	f.Add("ipv6")
	f.Add("bad")
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 16 {
			return
		}
		family, err := ParseFamily(input)
		if err == nil && family != IPv4 && family != IPv6 {
			t.Fatal("invalid family accepted")
		}
	})
}

func TestProbeTimingBothFamilies(t *testing.T) {
	for _, target := range []string{"100.64.0.2", "fd00::2"} {
		t.Run(target, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				addr := netip.MustParseAddr(target)
				conn := &timedEchoConn{target: addr}
				results, err := probeWithConn(context.Background(), addr, 3, time.Second, conn)
				if err != nil {
					t.Fatal(err)
				}
				want := Summary{Transmitted: 3, Received: 3, RTTMinMs: 1, RTTAvgMs: 2, RTTMaxMs: 3}
				if got := Summarize(results); got != want {
					t.Fatalf("got %+v, want %+v", got, want)
				}
			})
		})
	}
}

func TestAB05_TransmittedCountOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conn := &timedEchoConn{target: netip.MustParseAddr("100.64.0.2"), cancel: cancel}
	results, err := probeWithConn(ctx, conn.target, 2, time.Second, conn)
	if !errors.Is(err, context.Canceled) || Summarize(results).Transmitted != 1 {
		t.Fatalf("sent probe lost from partial results: %+v, %v", results, err)
	}
}

func TestAB05_CancelDuringFinalReply(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conn := &cancelOnReplyConn{timedEchoConn{target: netip.MustParseAddr("fd00::2")}, cancel}
	results, err := probeWithConn(ctx, conn.target, 1, time.Second, conn)
	if !errors.Is(err, context.Canceled) || len(results) != 1 || results[0].Status != StatusTimeout || results[0].RTT != 0 {
		t.Fatalf("canceled final read returned %+v, %v", results, err)
	}
}

type cancelOnReplyConn struct {
	timedEchoConn
	cancelRead context.CancelFunc
}

func (c *cancelOnReplyConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := c.timedEchoConn.ReadFrom(b)
	c.cancelRead()
	return n, addr, err
}

type timedEchoConn struct {
	target netip.Addr
	packet []byte
	writes int
	cancel context.CancelFunc
}

func (*timedEchoConn) SetDeadline(time.Time) error { return nil }
func (*timedEchoConn) Close() error                { return nil }
func (c *timedEchoConn) WriteTo(packet []byte, _ net.Addr) (int, error) {
	c.writes++
	c.packet = append([]byte(nil), packet...)
	if c.cancel != nil {
		c.cancel()
	}
	return len(packet), nil
}
func (c *timedEchoConn) ReadFrom(b []byte) (int, net.Addr, error) {
	time.Sleep(time.Duration(c.writes) * time.Millisecond)
	packet := append([]byte(nil), c.packet...)
	if c.target.Is4() {
		packet[0] = ipv4EchoReply
		packet = ipv4Packet(c.target, packet)
	} else {
		packet[0] = ipv6EchoReply
	}
	return copy(b, packet), &net.IPAddr{IP: net.IP(c.target.AsSlice())}, nil
}
