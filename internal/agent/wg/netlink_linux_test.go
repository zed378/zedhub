//go:build linux

package wg

import (
	"encoding/binary"
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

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
