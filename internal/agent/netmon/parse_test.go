package netmon

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
)

func buildNetlinkMsg(msgType uint16, payload []byte) []byte {
	total := nlmsgHdrLen + len(payload)
	aligned := (total + 3) &^ 3
	buf := make([]byte, aligned)
	binary.NativeEndian.PutUint32(buf[0:4], uint32(total)) //nolint:gosec // test helper uses small buffers
	binary.NativeEndian.PutUint16(buf[4:6], msgType)
	copy(buf[nlmsgHdrLen:], payload)
	return buf
}

func buildAttr(attrType uint16, val []byte) []byte {
	total := rtattrHdrLen + len(val)
	aligned := (total + 3) &^ 3
	buf := make([]byte, aligned)
	binary.NativeEndian.PutUint16(buf[0:2], uint16(total)) //nolint:gosec // test helper uses small buffers
	binary.NativeEndian.PutUint16(buf[2:4], attrType)
	copy(buf[4:], val)
	return buf
}

func buildAddrMsg(msgType uint16, family uint8, ifIndex uint32, attrs ...[]byte) []byte {
	payload := make([]byte, ifaddrMsgLen)
	payload[0] = family
	binary.NativeEndian.PutUint32(payload[4:8], ifIndex)
	for _, a := range attrs {
		payload = append(payload, a...)
	}
	return buildNetlinkMsg(msgType, payload)
}

func TestParseNetlinkMessages(t *testing.T) {
	t.Run("ipv4 prefers local over address", func(t *testing.T) {
		peer := []byte{198, 51, 100, 1}
		local := []byte{192, 0, 2, 10}
		raw := buildAddrMsg(rtmDelAddr, afInet, 7,
			buildAttr(ifaAddress, peer),
			buildAttr(ifaLocal, local),
		)
		msgs, ok := parseNetlinkMessages(raw)
		if !ok || len(msgs) != 1 {
			t.Fatalf("got %d msgs (ok=%v), want 1 (ok=true)", len(msgs), ok)
		}
		m := msgs[0]
		if !m.isAddr || !m.isDel || m.ifIndex != 7 || m.addr != netip.MustParseAddr("192.0.2.10") {
			t.Fatalf("unexpected msg: isAddr=%v isDel=%v ifIndex=%d addrValid=%v", m.isAddr, m.isDel, m.ifIndex, m.addr.IsValid())
		}
	})

	t.Run("ipv4 falls back to ifa_address", func(t *testing.T) {
		raw := buildAddrMsg(rtmNewAddr, afInet, 3,
			buildAttr(ifaAddress, []byte{192, 0, 2, 20}),
		)
		msgs, ok := parseNetlinkMessages(raw)
		if !ok || len(msgs) != 1 {
			t.Fatalf("got %d msgs (ok=%v), want 1", len(msgs), ok)
		}
		if !msgs[0].isAddr || msgs[0].isDel || msgs[0].addr != netip.MustParseAddr("192.0.2.20") {
			t.Fatalf("unexpected msg: isAddr=%v isDel=%v", msgs[0].isAddr, msgs[0].isDel)
		}
	})

	t.Run("ipv6 addr and route messages concatenated", func(t *testing.T) {
		v6 := netip.MustParseAddr("2001:db8::1").As16()
		var raw []byte
		raw = append(raw, buildAddrMsg(rtmDelAddr, afInet6, 12, buildAttr(ifaAddress, v6[:]))...)
		raw = append(raw, buildNetlinkMsg(rtmNewRoute, make([]byte, 12))...)
		raw = append(raw, buildNetlinkMsg(rtmDelRoute, make([]byte, 12))...)
		raw = append(raw, buildNetlinkMsg(1, nil)...) // NLMSG_NOOP ignored
		raw = append(raw, buildNetlinkMsg(3, nil)...) // NLMSG_DONE ignored

		msgs, ok := parseNetlinkMessages(raw)
		if !ok || len(msgs) != 3 {
			t.Fatalf("got %d msgs (ok=%v), want 3", len(msgs), ok)
		}
		if !msgs[0].isAddr || !msgs[0].isDel || msgs[0].ifIndex != 12 || msgs[0].addr != netip.MustParseAddr("2001:db8::1") {
			t.Fatalf("unexpected first msg")
		}
		if msgs[1].isAddr || msgs[1].isDel {
			t.Fatalf("expected RTM_NEWROUTE")
		}
		if msgs[2].isAddr || !msgs[2].isDel {
			t.Fatalf("expected RTM_DELROUTE")
		}
	})

	t.Run("malformed and truncated inputs never panic", func(t *testing.T) {
		badCases := [][]byte{
			nil,
			{},
			{1, 2, 3},
			make([]byte, 15),
			// length smaller than header
			{4, 0, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
			// length larger than buffer
			{255, 0, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
			// oversized input
			make([]byte, maxNetlinkBytes+1),
		}
		for _, tc := range badCases {
			_, _ = parseNetlinkMessages(tc)
		}
		// truncated ifaddrmsg
		shortAddr := buildNetlinkMsg(rtmNewAddr, make([]byte, 4))
		if msgs, _ := parseNetlinkMessages(shortAddr); len(msgs) != 0 {
			t.Fatalf("expected 0 msgs for short ifaddrmsg, got %d", len(msgs))
		}
		// bad rtaLen < 4
		badAttr := []byte{2, 0, byte(ifaLocal), 0, 1, 2, 3, 4}
		if msgs, _ := parseNetlinkMessages(buildAddrMsg(rtmDelAddr, afInet, 1, badAttr)); len(msgs) != 1 || msgs[0].addr.IsValid() {
			t.Fatalf("expected invalid addr for bad rtaLen")
		}
		// wrong address length (3 bytes instead of 4)
		if msgs, _ := parseNetlinkMessages(buildAddrMsg(rtmDelAddr, afInet, 1, buildAttr(ifaLocal, []byte{1, 2, 3}))); len(msgs) != 1 || msgs[0].addr.IsValid() {
			t.Fatalf("expected invalid addr for wrong addr len")
		}
		// unknown family ignored
		if msgs, _ := parseNetlinkMessages(buildAddrMsg(rtmDelAddr, 99, 1, buildAttr(ifaLocal, []byte{1, 2, 3, 4}))); len(msgs) != 0 {
			t.Fatalf("expected 0 msgs for unknown family, got %d", len(msgs))
		}
	})

	t.Run("message count is bounded", func(t *testing.T) {
		one := buildNetlinkMsg(rtmNewRoute, make([]byte, 4))
		var raw []byte
		for range maxNetlinkMessages + 20 {
			raw = append(raw, one...)
		}
		msgs, ok := parseNetlinkMessages(raw)
		if ok {
			t.Fatalf("expected truncation indicator ok=false")
		}
		if len(msgs) != maxNetlinkMessages {
			t.Fatalf("got %d msgs, want cap %d", len(msgs), maxNetlinkMessages)
		}
	})

	t.Run("nla flag mask applied", func(t *testing.T) {
		raw := buildAddrMsg(rtmDelAddr, afInet, 5,
			buildAttr(ifaLocal|0x8000, []byte{192, 0, 2, 55}),
		)
		msgs, ok := parseNetlinkMessages(raw)
		if !ok || len(msgs) != 1 || msgs[0].addr != netip.MustParseAddr("192.0.2.55") {
			t.Fatalf("expected addr with NLA flag mask applied")
		}
	})
}

func ipv4HexHost(a netip.Addr) string {
	b := a.As4()
	v := binary.NativeEndian.Uint32(b[:])
	const hexDigits = "0123456789ABCDEF"
	var out [8]byte
	for i := 7; i >= 0; i-- {
		out[i] = hexDigits[v&0xf]
		v >>= 4
	}
	return string(out[:])
}

func TestParseIPv4DefaultRoute(t *testing.T) {
	gw1 := ipv4HexHost(netip.MustParseAddr("192.0.2.1"))
	gw2 := ipv4HexHost(netip.MustParseAddr("198.51.100.1"))
	dstLan := ipv4HexHost(netip.MustParseAddr("192.0.2.0"))
	maskLan := ipv4HexHost(netip.MustParseAddr("255.255.255.0"))

	table := "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n" +
		"eth0\t" + dstLan + "\t00000000\t0001\t0\t0\t100\t" + maskLan + "\t0\t0\t0\n" +
		"wlan0\t00000000\t" + gw2 + "\t0003\t0\t0\t600\t00000000\t0\t0\t0\n" +
		"eth1\t00000000\t00000000\t0002\t0\t0\t10\t00000000\t0\t0\t0\n" + // not RTF_UP
		"eth0\t00000000\t" + gw1 + "\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"

	r, err := parseIPv4DefaultRoute([]byte(table))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.iface != "eth0" || r.gateway != netip.MustParseAddr("192.0.2.1") {
		t.Fatalf("unexpected route selected")
	}

	tie := "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n" +
		"eth1\t00000000\t" + gw2 + "\t0003\t0\t0\t100\t00000000\t0\t0\t0\n" +
		"eth0\t00000000\t" + gw1 + "\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
	rt, err := parseIPv4DefaultRoute([]byte(tie))
	if err != nil || rt.iface != "eth0" {
		t.Fatalf("expected deterministic tie-break to eth0, err=%v", err)
	}

	onlink := "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n" +
		"ppp0\t00000000\t00000000\t0001\t0\t0\t50\t00000000\t0\t0\t0\r\n"
	ro, err := parseIPv4DefaultRoute([]byte(onlink))
	if err != nil || ro.iface != "ppp0" || ro.gateway.IsValid() {
		t.Fatalf("expected on-link ppp0 default route, err=%v", err)
	}

	empty, err := parseIPv4DefaultRoute([]byte("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"))
	if err != nil || empty != (defaultRoute{}) {
		t.Fatalf("expected zero route, err=%v", err)
	}

	if _, err := parseIPv4DefaultRoute([]byte(strings.Repeat("x", maxProcRouteBytes+1))); err == nil {
		t.Fatalf("expected error on oversized input")
	}

	malformed := "hdr\nshort\neth0 zzzzzzzz 00000000 0003 0 0 1 00000000 0 0 0\n"
	if r, err := parseIPv4DefaultRoute([]byte(malformed)); err != nil || r != (defaultRoute{}) {
		t.Fatalf("expected zero route on malformed rows, err=%v", err)
	}
}

func TestParseIPv6DefaultRoute(t *testing.T) {
	zeros := "00000000000000000000000000000000"
	gw1 := "20010db8000000000000000000000001"
	gw2 := "20010db8000000000000000000000002"
	dst := "20010db8000000000000000000000000"

	table := strings.Join([]string{
		dst + " 20 " + zeros + " 00 " + gw1 + " 00000010 00000000 00000000 00000003 eth0",    // non-default
		zeros + " 00 " + zeros + " 00 " + gw2 + " 00000200 00000000 00000000 00000003 wlan0", // metric 0x200
		zeros + " 00 " + zeros + " 00 " + zeros + " 00000001 00000000 00000000 00000201 lo",  // RTF_REJECT
		zeros + " 00 " + zeros + " 00 " + gw1 + " 00000001 00000000 00000000 00000002 eth2",  // not RTF_UP
		zeros + " 00 " + dst + " 40 " + gw2 + " 00000001 00000000 00000000 00000003 eth3",    // src_plen != 0
		zeros + " 00 " + zeros + " 00 " + gw1 + " 00000064 00000000 00000000 00000003 eth0",  // metric 0x64 (winner)
		zeros + " 00 " + zeros + " 00 " + gw2 + " 00000064 00000000 00000000 00000003 eth1",  // tie -> eth0 wins
	}, "\n")

	r, err := parseIPv6DefaultRoute([]byte(table))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.iface != "eth0" || r.gateway != netip.MustParseAddr("2001:db8::1") {
		t.Fatalf("unexpected ipv6 route selected")
	}

	hexMetric := zeros + " 00 " + zeros + " 00 " + gw1 + " 00000010 0 0 00000003 eth1\n" +
		zeros + " 00 " + zeros + " 00 " + gw2 + " 0000000a 0 0 00000003 eth0\n"
	rh, err := parseIPv6DefaultRoute([]byte(hexMetric))
	if err != nil || rh.iface != "eth0" {
		t.Fatalf("expected hex metric 0x0a to win, err=%v", err)
	}

	if _, err := parseIPv6DefaultRoute([]byte(strings.Repeat("0", maxProcRouteBytes+1))); err == nil {
		t.Fatalf("expected error on oversized ipv6 input")
	}

	if r, err := parseIPv6DefaultRoute([]byte("bad\n" + zeros + " xx " + zeros + " 00 " + gw1 + " 01 0 0 03 eth0\n")); err != nil || r != (defaultRoute{}) {
		t.Fatalf("expected zero route on malformed ipv6 rows, err=%v", err)
	}
}

func FuzzParseNetlinkMessages(f *testing.F) {
	f.Add(buildAddrMsg(rtmNewAddr, afInet, 1, buildAttr(ifaLocal, []byte{192, 0, 2, 1})))
	f.Add(buildAddrMsg(rtmDelAddr, afInet6, 2, buildAttr(ifaAddress, make([]byte, 16))))
	f.Add(buildNetlinkMsg(rtmNewRoute, make([]byte, 12)))
	f.Add([]byte{0, 0, 0, 0})

	f.Fuzz(func(t *testing.T, data []byte) {
		msgs, _ := parseNetlinkMessages(data)
		if len(msgs) > maxNetlinkMessages {
			t.Fatalf("exceeded maxNetlinkMessages: %d", len(msgs))
		}
	})
}

func FuzzParseIPv4DefaultRoute(f *testing.F) {
	f.Add([]byte("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\neth0\t00000000\t010200C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"))
	f.Add([]byte(""))
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = parseIPv4DefaultRoute(data)
	})
}

func FuzzParseIPv6DefaultRoute(f *testing.F) {
	f.Add([]byte("00000000000000000000000000000000 00 00000000000000000000000000000000 00 20010db8000000000000000000000001 00000064 00000000 00000000 00000003 eth0\n"))
	f.Add([]byte(""))
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = parseIPv6DefaultRoute(data)
	})
}
