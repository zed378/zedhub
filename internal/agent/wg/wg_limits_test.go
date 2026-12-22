//go:build linux

package wg

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestAB04_LimitHandshakeSocketValidByteBoundary verifies readHandshakeSocket accepts
// a valid UAPI response of exactly handshakeMaxBytes and rejects one byte more (AB-04, AB-21).
func TestAB04_LimitHandshakeSocketValidByteBoundary(t *testing.T) {
	const prefix, suffix = "private_key=", "\nerrno=0\n\n"
	for _, size := range []int{handshakeMaxBytes, handshakeMaxBytes + 1} {
		client, server := net.Pipe()
		done := make(chan struct{})
		payload := prefix + strings.Repeat("x", size-len(prefix)-len(suffix)) + suffix
		go func() {
			defer close(done)
			defer func() { _ = server.Close() }()
			req := make([]byte, 7)
			if _, err := io.ReadFull(server, req); err != nil {
				return
			}
			_, _ = io.WriteString(server, payload)
		}()
		got, err := readHandshakeSocket(context.Background(), client)
		_ = client.Close()
		<-done
		if size == handshakeMaxBytes {
			if err != nil || len(got) != 0 {
				t.Fatalf("readHandshakeSocket rejected valid response at handshakeMaxBytes: %v", err)
			}
		} else if err == nil || got != nil {
			t.Fatalf("readHandshakeSocket accepted valid response at handshakeMaxBytes+1")
		}
	}
}

// TestAB04_LimitHandshakeFamilyByteBoundary verifies parseHandshakeFamily accepts a
// valid GENL reply of exactly handshakeMaxBytes and rejects one byte more (AB-04).
func TestAB04_LimitHandshakeFamilyByteBoundary(t *testing.T) {
	// Start with 4-byte genlmsghdr + 8-byte CTRL_ATTR_FAMILY_ID (4-byte header + 2-byte id + 2-byte pad).
	// The attribute list (handshakeMaxBytes-4) also fits the parseAttrs cap.
	makeBody := func(total int) []byte {
		id := make([]byte, 2)
		binary.NativeEndian.PutUint16(id, 42)
		body := append([]byte{unix.CTRL_CMD_NEWFAMILY, 2, 0, 0}, appendAttr(nil, unix.CTRL_ATTR_FAMILY_ID, id)...)
		// Pad with an ignored attribute (type 0) so total length reaches target.
		padValLen := total - len(body) - 4
		body = appendAttr(body, 0, make([]byte, padValLen))
		return body
	}
	atLimit := makeBody(handshakeMaxBytes)
	if len(atLimit) != handshakeMaxBytes {
		t.Fatalf("fixture length = %d, want %d", len(atLimit), handshakeMaxBytes)
	}
	if id, err := parseHandshakeFamily(atLimit); err != nil || id != 42 {
		t.Fatalf("parseHandshakeFamily(handshakeMaxBytes) = (%d, %v)", id, err)
	}
	if _, err := parseHandshakeFamily(append(append([]byte(nil), atLimit...), 0)); err == nil {
		t.Fatalf("parseHandshakeFamily accepted handshakeMaxBytes+1")
	}
}

// TestAB04_LimitParseNetlinkPacketsByteBoundary verifies parseNetlinkPackets accepts
// a valid packet of exactly netlinkMaxBytes and rejects netlinkMaxBytes+1 (ADR-120, AB-04).
func TestAB04_LimitParseNetlinkPacketsByteBoundary(t *testing.T) {
	packet := buildNetlinkMsg(unix.RTM_NEWLINK, unix.NLM_F_MULTI, 7, make([]byte, netlinkMaxBytes-unix.SizeofNlMsghdr))
	if len(packet) != netlinkMaxBytes {
		t.Fatalf("fixture length = %d, want %d", len(packet), netlinkMaxBytes)
	}
	if msgs, _, err := parseNetlinkPackets(packet, 7); err != nil || len(msgs) != 1 {
		t.Fatalf("parseNetlinkPackets(netlinkMaxBytes) = (len=%d err=%v)", len(msgs), err)
	}
	if _, _, err := parseNetlinkPackets(append(append([]byte(nil), packet...), 0), 7); err == nil {
		t.Fatalf("parseNetlinkPackets accepted netlinkMaxBytes+1")
	}
}

// TestAB04_LimitParseAttrsByteBoundary verifies parseAttrs accepts a valid attribute
// list of exactly 64 KiB (the local netlinkMaxBytes shadow in netlink_linux.go:327)
// and rejects one byte more (ADR-120, AB-04).
func TestAB04_LimitParseAttrsByteBoundary(t *testing.T) {
	const attrMaxBytes = 64 << 10
	// One attribute cannot fill the limit: its length field has 16 bits.
	atLimit := appendAttr(nil, unix.IFLA_IFNAME, make([]byte, attrMaxBytes/2-4))
	atLimit = appendAttr(atLimit, unix.IFLA_MTU, make([]byte, attrMaxBytes/2-4))
	if len(atLimit) != attrMaxBytes {
		t.Fatalf("fixture length = %d, want %d", len(atLimit), attrMaxBytes)
	}
	if attrs, err := parseAttrs(atLimit); err != nil || len(attrs) != 2 {
		t.Fatalf("parseAttrs(64 KiB) = (len=%d err=%v)", len(attrs), err)
	}
	if _, err := parseAttrs(append(append([]byte(nil), atLimit...), 0)); err == nil {
		t.Fatalf("parseAttrs accepted (64 KiB)+1")
	}
}
