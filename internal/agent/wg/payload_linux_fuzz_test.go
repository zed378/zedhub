//go:build linux

package wg

import (
	"testing"

	"golang.org/x/sys/unix"
)

// AB-04, ADR-120: malformed kernel payloads must not panic after frame splitting.
func FuzzNetlinkPayloads(f *testing.F) {
	for _, size := range []int{0, unix.SizeofIfInfomsg - 1, unix.SizeofIfInfomsg,
		unix.SizeofIfAddrmsg - 1, unix.SizeofIfAddrmsg, unix.SizeofRtMsg - 1,
		unix.SizeofRtMsg, netlinkMaxBytes, netlinkMaxBytes + 1} {
		f.Add(make([]byte, size))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		// The enclosing netlink frame enforces ADR-120 before dispatching payloads.
		if len(raw) > netlinkMaxBytes {
			if _, _, err := parseNetlinkPackets(raw, 1); err == nil {
				t.Fatal("oversized netlink frame accepted")
			}
			return
		}
		if _, tail, err := parseIfInfomsg(raw); err == nil && len(tail) != len(raw)-unix.SizeofIfInfomsg {
			t.Fatal("link payload consumed the wrong header length")
		}
		if _, tail, err := parseIfAddrmsg(raw); err == nil && len(tail) != len(raw)-unix.SizeofIfAddrmsg {
			t.Fatal("address payload consumed the wrong header length")
		}
		if _, tail, err := parseRtMsg(raw); err == nil && len(tail) != len(raw)-unix.SizeofRtMsg {
			t.Fatal("route payload consumed the wrong header length")
		}
	})
}
