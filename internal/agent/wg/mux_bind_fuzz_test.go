package wg

import (
	"bytes"
	"net/netip"
	"testing"

	"github.com/zed378/zedhub/internal/stun"
	"golang.zx2c4.com/wireguard/conn"
)

func FuzzSTUNDemuxClassify(f *testing.F) {
	id := stun.TransactionID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	req := stun.AppendRequest(nil, id, true)
	resp, err := stun.AppendResponse(nil, id, netip.MustParseAddrPort("192.0.2.1:3478"), true)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(req)
	f.Add(resp)
	f.Add(makeSTUNError(id))
	f.Add(resp[:stun.HeaderBytes-1])
	for _, msgType := range []byte{1, 2, 3, 4} {
		wg := makeWGTestPacket(msgType, 32)
		f.Add(wg)
		// WireGuard packet colliding with STUN magic cookie at bytes 4..7.
		wgCookie := bytes.Clone(wg)
		copy(wgCookie[4:8], []byte{0x21, 0x12, 0xa4, 0x42})
		f.Add(wgCookie)
	}
	oversized := make([]byte, stun.MaxMessageBytes+1)
	copy(oversized, resp)
	f.Add(oversized)

	mux := NewMuxBind(newFakeBind(51820, 1))
	ep := fakeEndpoint{raw: "198.51.100.1:3478"}
	packets := make([][]byte, 1)
	sizes := make([]int, 1)
	eps := []conn.Endpoint{ep}

	f.Fuzz(func(t *testing.T, raw []byte) {
		orig := bytes.Clone(raw)
		packets[0] = raw
		sizes[0] = len(raw)

		// Drain any prior packet so each iteration starts with an empty queue.
		select {
		case <-mux.STUNPackets():
		default:
		}

		mux.demux(packets, sizes, eps, 1)

		kind := stun.Classify(orig)
		isWG := len(orig) >= 4 && orig[0] >= 1 && orig[0] <= 4 && orig[1] == 0 && orig[2] == 0 && orig[3] == 0
		if isWG {
			if kind != stun.KindNone {
				t.Fatalf("WireGuard packet %x classified as STUN kind %d", orig, kind)
			}
			if sizes[0] != len(orig) || !bytes.Equal(packets[0], orig) {
				t.Fatalf("WireGuard packet mutated or dropped: size=%d want=%d", sizes[0], len(orig))
			}
		}

		if kind == stun.KindNone {
			if sizes[0] != len(orig) {
				t.Fatalf("KindNone packet taken from WireGuard: size=%d want=%d", sizes[0], len(orig))
			}
		} else {
			if sizes[0] != 0 {
				t.Fatalf("STUN kind %d was not removed from WireGuard batch: size=%d", kind, sizes[0])
			}
		}

		select {
		case got := <-mux.STUNPackets():
			if kind != stun.KindSuccess {
				t.Fatalf("non-success kind %d entered STUN queue", kind)
			}
			if !bytes.Equal(got.Data, orig) {
				t.Fatalf("queued STUN bytes differ from input")
			}
			if got.From != netip.MustParseAddrPort("198.51.100.1:3478") {
				t.Fatalf("queued STUN From = %v", got.From)
			}
			if len(raw) > 0 {
				raw[0] ^= 0xff
				if !bytes.Equal(got.Data, orig) {
					t.Fatalf("queued STUN Data aliases packet buffer")
				}
			}
		default:
			if kind == stun.KindSuccess {
				t.Fatalf("KindSuccess packet with valid endpoint was not queued")
			}
		}
	})
}
