package main

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func buildNATPMPMapRequest(intPort, sugPort uint16, lifetime uint32) []byte {
	req := make([]byte, 12)
	req[0] = 0
	req[1] = 1
	putUint16(req[4:6], intPort)
	putUint16(req[6:8], sugPort)
	putUint32(req[8:12], lifetime)
	return req
}

func TestNATPMPOpcodesVersionAndDelete(t *testing.T) {
	ev := filepath.Join(t.TempDir(), "events")
	clock := newFakeClock()
	ctx, cancel := context.WithCancel(context.Background())
	cfg := testConfig("natpmp", ev)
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

	// Opcode 0: external address request -> exact 12-byte response.
	clock.advance(12 * time.Second)
	got := sendRecvUDP(t, conn, []byte{0, 0})
	wantExt := make([]byte, 12)
	wantExt[0] = 0
	wantExt[1] = 128
	putUint16(wantExt[2:4], 0)
	putUint32(wantExt[4:8], 12)
	v4 := cfg.external.As4()
	copy(wantExt[8:12], v4[:])
	assertBytes(t, "external addr", got, wantExt)

	// Opcode 1: add mapping (lifetime clamped to 3600, ext port 47000).
	clock.advance(3 * time.Second)
	got = sendRecvUDP(t, conn, buildNATPMPMapRequest(local.Port(), 0, 9999))
	wantAdd := make([]byte, 16)
	wantAdd[0], wantAdd[1] = 0, 129
	putUint32(wantAdd[4:8], 15)
	putUint16(wantAdd[8:10], local.Port())
	putUint16(wantAdd[10:12], 47000)
	putUint32(wantAdd[12:16], 3600)
	assertBytes(t, "add", got, wantAdd)

	// Opcode 1: renew with suggested port 47007.
	clock.advance(5 * time.Second)
	got = sendRecvUDP(t, conn, buildNATPMPMapRequest(local.Port(), 47007, 600))
	wantRenew := make([]byte, 16)
	wantRenew[0], wantRenew[1] = 0, 129
	putUint32(wantRenew[4:8], 20)
	putUint16(wantRenew[8:10], local.Port())
	putUint16(wantRenew[10:12], 47007)
	putUint32(wantRenew[12:16], 600)
	assertBytes(t, "renew", got, wantRenew)

	// Version 2 datagram -> exact 8-byte unsupported version response.
	v2 := make([]byte, 60)
	v2[0], v2[1] = 2, 1
	got = sendRecvUDP(t, conn, v2)
	wantVer := make([]byte, 8)
	wantVer[0], wantVer[1] = 0, 128|1
	putUint16(wantVer[2:4], 1)
	putUint32(wantVer[4:8], 20)
	assertBytes(t, "v2 unsupp version", got, wantVer)

	// Unsupported opcode (TCP = 2) -> exact 8-byte unsupported opcode response.
	got = sendRecvUDP(t, conn, []byte{0, 2, 0, 0, 0, 1, 0, 1, 0, 0, 0, 10})
	wantOp := make([]byte, 8)
	wantOp[0], wantOp[1] = 0, 128|2
	putUint16(wantOp[2:4], 5)
	putUint32(wantOp[4:8], 20)
	assertBytes(t, "unsupp opcode", got, wantOp)

	// Lifetime 0 deletes.
	clock.advance(2 * time.Second)
	got = sendRecvUDP(t, conn, buildNATPMPMapRequest(local.Port(), 0, 0))
	wantDel := make([]byte, 16)
	wantDel[0], wantDel[1] = 0, 129
	putUint32(wantDel[4:8], 22)
	putUint16(wantDel[8:10], local.Port())
	putUint16(wantDel[10:12], 0)
	putUint32(wantDel[12:16], 0)
	assertBytes(t, "delete", got, wantDel)

	// Oversized datagram ignored.
	oversized := make([]byte, maxDatagram+1)
	assertNoReply(t, conn, oversized)

	p := uint16Str(local.Port())
	assertLines(t, readEvents(t, ev), []string{
		"ready natpmp",
		"add 47000 127.0.0.1 " + p + " 3600",
		"renew 47007 127.0.0.1 " + p + " 600",
		"delete 47007 127.0.0.1 " + p,
	})
}
