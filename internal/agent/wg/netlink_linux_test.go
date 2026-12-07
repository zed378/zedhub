//go:build linux

package wg

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
)

func TestAB04_NetlinkDumpTotalBounds(t *testing.T) {
	packet := buildNetlinkMsg(unix.RTM_NEWLINK, unix.NLM_F_MULTI, 7, make([]byte, 1024))
	reads := 0
	msgs, err := readNetlinkDump(context.Background(), 7, true, func(buf []byte) (int, error) {
		reads++
		return copy(buf, packet), nil
	})
	if err == nil || msgs != nil || reads > (256<<10)/len(packet)+1 {
		t.Fatalf("unbounded/partial dump: reads=%d messages=%d err=%v", reads, len(msgs), err)
	}
}

func TestAB04_NetlinkDumpCountsUnrelatedMessages(t *testing.T) {
	packet := buildNetlinkMsg(unix.RTM_NEWLINK, unix.NLM_F_MULTI, 8, nil)
	reads := 0
	_, err := readNetlinkDump(context.Background(), 7, true, func(buf []byte) (int, error) {
		reads++
		return copy(buf, packet), nil
	})
	if err == nil || reads > 16385 {
		t.Fatalf("unrelated packets bypassed dump bound: reads=%d err=%v", reads, err)
	}
}

func TestAB10_NetlinkCanceledDump(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := readNetlinkDump(ctx, 7, true, func([]byte) (int, error) {
		t.Fatal("canceled dump read from socket")
		return 0, nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled dump: %v", err)
	}
}

// P1-09 / AB-03 / AB-10: incomplete kernel dumps cannot authorize device state.
func TestAB10_NetlinkDumpRejectsFailedDone(t *testing.T) {
	negativeErrno := -int32(unix.EINTR)
	errPayload := make([]byte, 4)
	binary.NativeEndian.PutUint32(errPayload, uint32(negativeErrno))
	for _, tc := range []struct {
		name    string
		flags   uint16
		payload []byte
		// advertised overrides the header length: buildNetlinkMsg aligns it, which
		// would turn a one-byte payload into four zero bytes.
		advertised uint32
	}{
		{name: "interrupted", flags: unix.NLM_F_DUMP_INTR},
		{name: "negative-errno", payload: errPayload},
		{name: "truncated-errno", payload: []byte{0}, advertised: unix.SizeofNlMsghdr + 1},
		{name: "positive-errno", payload: []byte{1, 1, 1, 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			partial := buildNetlinkMsg(unix.RTM_NEWLINK, unix.NLM_F_MULTI, 7, nil)
			done := buildNetlinkMsg(unix.NLMSG_DONE, tc.flags, 7, tc.payload)
			if tc.advertised != 0 {
				binary.NativeEndian.PutUint32(done[0:4], tc.advertised)
			}
			packet := append(partial, done...)
			if msgs, done, err := parseNetlinkPackets(packet, 7); err == nil || done || msgs != nil {
				t.Errorf("failed DONE accepted: messages=%d done=%t err=%v", len(msgs), done, err)
			}
			msgs, err := readNetlinkDump(context.Background(), 7, true, func(buf []byte) (int, error) {
				return copy(buf, packet), nil
			})
			if err == nil || msgs != nil {
				t.Errorf("failed dump returned partial state: messages=%d err=%v", len(msgs), err)
			}
		})
	}
}

func TestNetlinkDoneAllowsZeroStatus(t *testing.T) {
	for _, payload := range [][]byte{nil, make([]byte, 4)} {
		packet := buildNetlinkMsg(unix.NLMSG_DONE, 0, 7, payload)
		if _, done, err := parseNetlinkPackets(packet, 7); err != nil || !done {
			t.Fatalf("successful DONE rejected: done=%t err=%v", done, err)
		}
	}
}

func TestAB04_NetlinkParserOversize(t *testing.T) {
	if _, _, err := parseNetlinkPackets(make([]byte, (256<<10)+1), 7); err == nil {
		t.Fatal("oversized packet accepted")
	}
	if _, err := parseAttrs(make([]byte, (64<<10)+1)); err == nil {
		t.Fatal("oversized attributes accepted")
	}
}

// ADR-120, PG-35: the initial dump budget includes the terminating header.
func TestAB05_NetlinkDumpByteBoundary(t *testing.T) {
	for _, extra := range []int{0, 1} {
		t.Run(fmt.Sprintf("extra_%d", extra), func(t *testing.T) {
			packet := buildNetlinkMsg(unix.RTM_NEWLINK, unix.NLM_F_MULTI, 7, make([]byte, (256<<10)-2*unix.SizeofNlMsghdr))
			done := append(buildNetlinkMsg(unix.NLMSG_DONE, 0, 7, nil), make([]byte, extra)...)
			reads := 0
			msgs, err := readNetlinkDump(context.Background(), 7, true, func(buf []byte) (int, error) {
				reads++
				if reads == 1 {
					return copy(buf, packet), nil
				}
				if reads != 2 {
					t.Fatal("dump read beyond terminator")
				}
				return copy(buf, done), nil
			})
			if extra == 0 {
				if err != nil || len(msgs) != 1 || reads != 2 {
					t.Fatalf("exact byte ceiling: reads=%d messages=%d err=%v", reads, len(msgs), err)
				}
			} else if err == nil || msgs != nil || err.Error() != "netlink: response byte limit exceeded" {
				t.Fatalf("one byte over did not fail closed: messages=%d err=%v", len(msgs), err)
			}
		})
	}
}

// AB-05 counts unrelated sequences too, so they cannot bypass the dump ceiling.
func TestAB05_NetlinkDumpHeaderBoundary(t *testing.T) {
	for _, seq := range []uint32{7, 8} {
		for _, extra := range []int{0, 1} {
			t.Run(fmt.Sprintf("seq_%d_extra_%d", seq, extra), func(t *testing.T) {
				packet := buildNetlinkMsg(unix.RTM_NEWLINK, unix.NLM_F_MULTI, seq, nil)
				reads := 0
				msgs, err := readNetlinkDump(context.Background(), 7, true, func(buf []byte) (int, error) {
					reads++
					if reads > 16384+extra {
						t.Fatal("dump exceeded header ceiling without refusal")
					}
					if reads == 16384+extra {
						return copy(buf, buildNetlinkMsg(unix.NLMSG_DONE, 0, 7, nil)), nil
					}
					return copy(buf, packet), nil
				})
				if extra != 0 {
					if err == nil || msgs != nil {
						t.Fatalf("one header over did not fail closed: messages=%d err=%v", len(msgs), err)
					}
					return
				}
				want := 0
				if seq == 7 {
					want = 16383
				}
				if err != nil || len(msgs) != want || reads != 16384 {
					t.Fatalf("exact header ceiling: reads=%d messages=%d want=%d err=%v", reads, len(msgs), want, err)
				}
			})
		}
	}
}

func TestParseAttrsRejectsTruncatedAlignment(t *testing.T) {
	// The attribute header and value are complete, but the required alignment
	// padding is truncated. A parser must not silently accept the suffix.
	raw := make([]byte, 5)
	binary.NativeEndian.PutUint16(raw[:2], 5)
	binary.NativeEndian.PutUint16(raw[2:4], unix.IFLA_IFNAME)
	raw[4] = 'x'
	if _, err := parseAttrs(raw); err == nil {
		t.Fatal("parseAttrs accepted truncated alignment padding")
	}
}

func TestParseNetlinkPacketsRejectsTrailingBytes(t *testing.T) {
	packet := make([]byte, unix.SizeofNlMsghdr+1)
	binary.NativeEndian.PutUint32(packet[:4], uint32(unix.SizeofNlMsghdr))
	binary.NativeEndian.PutUint16(packet[4:6], unix.NLMSG_DONE)
	binary.NativeEndian.PutUint32(packet[8:12], 9)
	if _, _, err := parseNetlinkPackets(packet, 9); err == nil {
		t.Fatal("parseNetlinkPackets accepted bytes after the final aligned message")
	}
}

func TestParseNetlinkPacketsRejectsUnsignedLengthOverflow(t *testing.T) {
	packet := make([]byte, unix.SizeofNlMsghdr)
	binary.NativeEndian.PutUint32(packet[:4], ^uint32(0))
	if _, _, err := parseNetlinkPackets(packet, 9); err == nil {
		t.Fatal("parseNetlinkPackets accepted a message length larger than its datagram")
	}
}

func TestNetlinkMessageLengthChecksBeforeIntConversion(t *testing.T) {
	for _, length := range []uint32{0x80000000, ^uint32(0)} {
		if got, ok := checkedNetlinkLength(length, netlinkMaxBytes); ok {
			t.Errorf("checkedNetlinkLength(%d) = %d, true; want rejected", length, got)
		}
	}
	if got, ok := checkedNetlinkLength(unix.SizeofNlMsghdr, netlinkMaxBytes); !ok || got != unix.SizeofNlMsghdr {
		t.Errorf("checkedNetlinkLength(header size) = %d, %t; want %d, true", got, ok, unix.SizeofNlMsghdr)
	}
}

func TestManagerRefusesUnownedOperations(t *testing.T) {
	m := &Manager{}
	if err := m.requireOwnership(); !errors.Is(err, ErrOwnershipCollision) {
		t.Fatalf("requireOwnership() = %v, want %v", err, ErrOwnershipCollision)
	}
	m.owned = true
	if err := m.requireOwnership(); err != nil {
		t.Fatalf("owned manager rejected: %v", err)
	}
}

func FuzzParseNetlinkPackets(f *testing.F) {
	seed := make([]byte, unix.SizeofNlMsghdr)
	binary.NativeEndian.PutUint32(seed[:4], uint32(unix.SizeofNlMsghdr))
	binary.NativeEndian.PutUint16(seed[4:6], unix.NLMSG_DONE)
	binary.NativeEndian.PutUint32(seed[8:12], 7)
	f.Add(seed, uint32(7))
	f.Fuzz(func(t *testing.T, raw []byte, seq uint32) {
		_, _, _ = parseNetlinkPackets(raw, seq)
	})
}

func FuzzParseAttrs(f *testing.F) {
	seed := make([]byte, 8)
	binary.NativeEndian.PutUint16(seed[:2], 5)
	binary.NativeEndian.PutUint16(seed[2:4], unix.IFLA_IFNAME)
	seed[4] = 'x'
	f.Add(seed)
	f.Fuzz(func(t *testing.T, raw []byte) {
		_, _ = parseAttrs(raw)
	})
}

// AB-03: only kernel-derived address routes are ignored; every other route is verified.
func TestAB03_KernelAddressRoutesIgnoredNarrowly(t *testing.T) {
	host6 := netip.MustParsePrefix("fd00:db8::1/128")
	for _, c := range []struct {
		protocol uint8
		dst      netip.Prefix
		ignored  bool
	}{
		{unix.RTPROT_KERNEL, host6, true},
		{unix.RTPROT_KERNEL, netip.MustParsePrefix("fe80::/64"), true},
		{zedhubRouteProtocol, host6, false},
		{unix.RTPROT_STATIC, host6, false},
		{unix.RTPROT_KERNEL, netip.MustParsePrefix("fd00:db8::/64"), false},
		{unix.RTPROT_KERNEL, netip.MustParsePrefix("100.64.0.1/32"), false},
		{unix.RTPROT_KERNEL, netip.MustParsePrefix("::/0"), false},
	} {
		if got := isKernelAddressRoute(c.protocol, c.dst); got != c.ignored {
			t.Fatalf("isKernelAddressRoute(%d, %v) = %v, want %v", c.protocol, c.dst, got, c.ignored)
		}
	}
}
