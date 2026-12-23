package main

import (
	"context"
	"net"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

func buildPCPMapRequest(lifetime uint32, clientIP netip.Addr, nonce [12]byte, proto byte, intPort, sugPort uint16, sugIP netip.Addr) []byte {
	req := make([]byte, 60)
	req[0] = 2 // version
	req[1] = 1 // MAP opcode
	putUint32(req[4:8], lifetime)
	cip := mappedIPv4Bytes(clientIP)
	copy(req[8:24], cip[:])
	copy(req[24:36], nonce[:])
	req[36] = proto
	putUint16(req[40:42], intPort)
	putUint16(req[42:44], sugPort)
	sip := mappedIPv4Bytes(sugIP)
	copy(req[44:60], sip[:])
	return req
}

func wantPCPMapResponse(result byte, lifetime, epoch uint32, nonce [12]byte, proto byte, intPort, extPort uint16, extIP netip.Addr) []byte {
	resp := make([]byte, 60)
	resp[0] = 2
	resp[1] = 0x81
	resp[3] = result
	putUint32(resp[4:8], lifetime)
	putUint32(resp[8:12], epoch)
	copy(resp[24:36], nonce[:])
	resp[36] = proto
	putUint16(resp[40:42], intPort)
	putUint16(resp[42:44], extPort)
	eip := mappedIPv4Bytes(extIP)
	copy(resp[44:60], eip[:])
	return resp
}

func TestPCPAddRenewNonceDelete(t *testing.T) {
	ev := filepath.Join(t.TempDir(), "events")
	clock := newFakeClock()
	ctx, cancel := context.WithCancel(context.Background())
	cfg := testConfig("pcp", ev)
	srv, err := startServer(ctx, cfg, testOptions(clock))
	if err != nil {
		t.Fatalf("startServer: %v", err)
	}
	defer func() {
		cancel()
		if err := srv.wait(); err != nil {
			t.Errorf("wait: %v", err)
		}
	}()

	conn := dialLoopbackUDP(t, srv.udpAddr())
	local := conn.LocalAddr().(*net.UDPAddr).AddrPort()
	nonce1 := [12]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	nonce2 := [12]byte{12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1}

	// Add with requested lifetime 7200 -> clamped to 3600, granted external port 47000.
	clock.advance(10 * time.Second)
	req := buildPCPMapRequest(7200, local.Addr(), nonce1, 17, local.Port(), 0, netip.Addr{})
	got := sendRecvUDP(t, conn, req)
	want := wantPCPMapResponse(0, 3600, 10, nonce1, 17, local.Port(), 47000, cfg.external)
	assertBytes(t, "add", got, want)

	// Renew with same nonce and suggested port 48001 -> grants 48001.
	clock.advance(5 * time.Second)
	req = buildPCPMapRequest(1800, local.Addr(), nonce1, 17, local.Port(), 48001, netip.Addr{})
	got = sendRecvUDP(t, conn, req)
	want = wantPCPMapResponse(0, 1800, 15, nonce1, 17, local.Port(), 48001, cfg.external)
	assertBytes(t, "renew suggested", got, want)

	// Renew with same nonce and suggested port 0 -> keeps 48001.
	clock.advance(5 * time.Second)
	req = buildPCPMapRequest(1200, local.Addr(), nonce1, 17, local.Port(), 0, netip.Addr{})
	got = sendRecvUDP(t, conn, req)
	want = wantPCPMapResponse(0, 1200, 20, nonce1, 17, local.Port(), 48001, cfg.external)
	assertBytes(t, "renew keep", got, want)

	// Same internal address and port with different nonce -> NOT_AUTHORIZED (2).
	clock.advance(1 * time.Second)
	req = buildPCPMapRequest(3600, local.Addr(), nonce2, 17, local.Port(), 49000, netip.Addr{})
	got = sendRecvUDP(t, conn, req)
	want = make([]byte, 60)
	want[0], want[1], want[3] = 2, 0x81, 2
	putUint32(want[8:12], 21)
	copy(want[24:60], req[24:60])
	assertBytes(t, "wrong nonce", got, want)

	// Delete with wrong nonce -> NOT_AUTHORIZED (2), mapping stays.
	req = buildPCPMapRequest(0, local.Addr(), nonce2, 17, local.Port(), 0, netip.Addr{})
	got = sendRecvUDP(t, conn, req)
	want = make([]byte, 60)
	want[0], want[1], want[3] = 2, 0x81, 2
	putUint32(want[8:12], 21)
	copy(want[24:60], req[24:60])
	assertBytes(t, "delete wrong nonce", got, want)

	// Delete with matching nonce -> SUCCESS (0), lifetime 0, external port 0.
	clock.advance(4 * time.Second)
	req = buildPCPMapRequest(0, local.Addr(), nonce1, 17, local.Port(), 48001, netip.Addr{})
	got = sendRecvUDP(t, conn, req)
	want = wantPCPMapResponse(0, 0, 25, nonce1, 17, local.Port(), 0, netip.IPv4Unspecified())
	assertBytes(t, "delete", got, want)

	// Delete non-existent mapping -> SUCCESS (0), no delete event.
	got = sendRecvUDP(t, conn, req)
	assertBytes(t, "delete missing", got, want)

	p := uint16Str(local.Port())
	assertLines(t, readEvents(t, ev), []string{
		"ready pcp",
		"add 47000 127.0.0.1 " + p + " 3600",
		"renew 48001 127.0.0.1 " + p + " 1800",
		"renew 48001 127.0.0.1 " + p + " 1200",
		"deny",
		"deny",
		"delete 48001 127.0.0.1 " + p,
	})
}

func TestPCPErrorsAndBounds(t *testing.T) {
	ev := filepath.Join(t.TempDir(), "events")
	clock := newFakeClock()
	ctx, cancel := context.WithCancel(context.Background())
	srv, err := startServer(ctx, testConfig("pcp", ev), testOptions(clock))
	if err != nil {
		t.Fatalf("startServer: %v", err)
	}
	defer func() {
		cancel()
		if err := srv.wait(); err != nil {
			t.Errorf("wait: %v", err)
		}
	}()

	conn := dialLoopbackUDP(t, srv.udpAddr())
	local := conn.LocalAddr().(*net.UDPAddr).AddrPort()
	nonce := [12]byte{9, 9, 9}

	// Unsupported version (NAT-PMP v0 2-byte request) -> 24-byte PCP v2 UNSUPP_VERSION (1).
	clock.advance(7 * time.Second)
	got := sendRecvUDP(t, conn, []byte{0, 0})
	wantVer := make([]byte, 24)
	wantVer[0], wantVer[1], wantVer[3] = 2, 0x80, 1
	putUint32(wantVer[8:12], 7)
	assertBytes(t, "v0 unsupp version", got, wantVer)

	// Unsupported version (v3 request) -> same 24-byte answer.
	v3 := buildPCPMapRequest(3600, local.Addr(), nonce, 17, local.Port(), 0, netip.Addr{})
	v3[0] = 3
	assertBytes(t, "v3 unsupp version", sendRecvUDP(t, conn, v3), wantVer)

	// Client address mismatch -> ADDRESS_MISMATCH (12).
	mismatch := buildPCPMapRequest(3600, netip.MustParseAddr("127.0.0.2"), nonce, 17, local.Port(), 0, netip.Addr{})
	got = sendRecvUDP(t, conn, mismatch)
	wantMM := make([]byte, 60)
	wantMM[0], wantMM[1], wantMM[3] = 2, 0x81, 12
	putUint32(wantMM[8:12], 7)
	copy(wantMM[24:60], mismatch[24:60])
	assertBytes(t, "address mismatch", got, wantMM)

	// Unsupported opcode (PEER = 2) -> 24-byte UNSUPP_OPCODE (4).
	peer := buildPCPMapRequest(3600, local.Addr(), nonce, 17, local.Port(), 0, netip.Addr{})
	peer[1] = 2
	wantOp := make([]byte, 24)
	wantOp[0], wantOp[1], wantOp[3] = 2, 0x82, 4
	putUint32(wantOp[8:12], 7)
	assertBytes(t, "unsupp opcode", sendRecvUDP(t, conn, peer), wantOp)

	// Unsupported protocol (TCP = 6) -> 60-byte UNSUPP_PROTOCOL (9).
	tcp := buildPCPMapRequest(3600, local.Addr(), nonce, 6, local.Port(), 0, netip.Addr{})
	got = sendRecvUDP(t, conn, tcp)
	wantProto := make([]byte, 60)
	wantProto[0], wantProto[1], wantProto[3] = 2, 0x81, 9
	putUint32(wantProto[8:12], 7)
	copy(wantProto[24:60], tcp[24:60])
	assertBytes(t, "unsupp proto", got, wantProto)

	// Oversized datagram (> 1100 bytes) ignored.
	oversized := make([]byte, maxDatagram+1)
	oversized[0], oversized[1] = 2, 1
	assertNoReply(t, conn, oversized)

	// Mapping cap: 16 entries succeed, 17th returns NO_RESOURCES (8).
	for i := range uint16(maxMappings) {
		n := [12]byte{byte(i + 1)}
		req := buildPCPMapRequest(3600, local.Addr(), n, 17, 20000+i, 0, netip.Addr{})
		resp := sendRecvUDP(t, conn, req)
		if resp[3] != 0 {
			t.Fatalf("mapping %d failed with result %d", i, resp[3])
		}
	}
	req17 := buildPCPMapRequest(3600, local.Addr(), [12]byte{99}, 17, 20000+maxMappings, 0, netip.Addr{})
	got = sendRecvUDP(t, conn, req17)
	wantFull := make([]byte, 60)
	wantFull[0], wantFull[1], wantFull[3] = 2, 0x81, 8
	putUint32(wantFull[8:12], 7)
	copy(wantFull[24:60], req17[24:60])
	assertBytes(t, "no resources", got, wantFull)
}
