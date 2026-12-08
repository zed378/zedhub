//go:build linux

package wg

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

// AB-21: failed multipart reads must not leave device data in scratch storage.
func TestAB21_NetlinkDumpClearsReceiveBufferAfterFailure(t *testing.T) {
	for _, failure := range []string{"receive", "parse", "cancel", "byte-limit"} {
		t.Run(failure, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			packet := buildNetlinkMsg(unix.RTM_NEWLINK, unix.NLM_F_MULTI, 7, bytes.Repeat([]byte{0xa5}, 64))
			var scratch []byte
			reads := 0
			msgs, err := readNetlinkDump(ctx, 7, true, func(buf []byte) (int, error) {
				scratch = buf
				reads++
				if reads == 1 {
					if failure == "cancel" {
						cancel()
					}
					return copy(buf, packet), nil
				}
				if reads != 2 {
					t.Fatal("read beyond injected failure")
				}
				switch failure {
				case "receive":
					return 0, unix.EIO
				case "parse":
					return copy(buf, []byte{1}), nil
				case "byte-limit":
					return len(buf), nil
				default:
					t.Fatal("read after cancellation")
					return 0, nil
				}
			})
			if err == nil || msgs != nil {
				t.Fatal("failed dump returned partial state")
			}
			if failure == "cancel" && !errors.Is(err, context.Canceled) {
				t.Fatal("cancellation cause lost")
			}
			if len(scratch) == 0 || !bytes.Equal(scratch, make([]byte, len(scratch))) {
				t.Fatal("failed dump retained receive bytes")
			}
		})
	}
}

// AB-21: clearing transport scratch must preserve successful caller-owned data.
func TestAB21_NetlinkDumpClearsScratchPreservesResult(t *testing.T) {
	packet := buildNetlinkMsg(unix.RTM_NEWLINK, unix.NLM_F_MULTI, 7, []byte{1, 2, 3, 4})
	done := buildNetlinkMsg(unix.NLMSG_DONE, 0, 7, nil)
	var scratch []byte
	reads := 0
	msgs, err := readNetlinkDump(context.Background(), 7, true, func(buf []byte) (int, error) {
		scratch = buf
		reads++
		switch reads {
		case 1:
			return copy(buf, packet), nil
		case 2:
			return copy(buf, done), nil
		default:
			t.Fatal("read beyond terminator")
			return 0, nil
		}
	})
	if err != nil || len(msgs) != 1 || !bytes.Equal(msgs[0].data, []byte{1, 2, 3, 4}) {
		t.Fatal("successful dump lost caller-owned payload")
	}
	if len(scratch) == 0 || !bytes.Equal(scratch, make([]byte, len(scratch))) {
		t.Fatal("successful dump retained receive bytes")
	}
}
