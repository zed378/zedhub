package filter

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
)

// AB-04: use valid JSON on both sides of the byte limit so malformed input
// cannot conceal a missing readback size check.
func TestAB04_ReadbackByteBoundary(t *testing.T) {
	fixture := readFixture(t, "closed")
	for _, size := range []int{1048576, 1048577} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			raw := append(bytes.Clone(fixture), bytes.Repeat([]byte(" "), size-len(fixture))...)
			snapshot, err := ParseAndVerifyTableJSON(raw, "zhlab-smoke", "zhlab-wg")
			if size == 1048576 {
				if err != nil || snapshot == nil {
					t.Fatalf("maximum valid readback rejected: %v", err)
				}
			} else if !errors.Is(err, ErrReadbackMismatch) || snapshot != nil {
				t.Fatalf("oversized valid readback returned snapshot=%v, error=%v", snapshot != nil, err)
			}
		})
	}
}

// ADR-056 and AB-04: the two families may each fill their own quota, but
// neither may exceed it even when every tuple is otherwise valid and unique.
func TestAB04_ReadbackLiveSetBoundary(t *testing.T) {
	for _, tc := range []struct {
		name  string
		live4 int
		live6 int
		valid bool
	}{
		{"both-at-limit", 2048, 2048, true},
		{"extra-ipv4", 2049, 2048, false},
		{"extra-ipv6", 2048, 2049, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var root map[string][]map[string]any
			if err := json.Unmarshal(readFixture(t, "closed"), &root); err != nil {
				t.Fatal(err)
			}
			for _, entry := range root["nftables"] {
				set, ok := entry["set"].(map[string]any)
				if !ok {
					continue
				}
				count, src, dst := 0, "100.64.0.1", "100.64.0.2"
				switch set["name"] {
				case "live4":
					count = tc.live4
				case "live6":
					count, src, dst = tc.live6, "fd00::1", "fd00::2"
				default:
					continue
				}
				elems := make([]any, count)
				for i := range elems {
					elems[i] = map[string]any{"elem": map[string]any{
						"val": map[string]any{"concat": []any{src, dst, 123, i}}, "timeout": 5, "expires": 5,
					}}
				}
				set["elem"] = elems
			}
			raw, err := json.Marshal(root)
			if err != nil {
				t.Fatal(err)
			}
			if len(raw) > 1048576 {
				t.Fatal("live-set fixture exceeds the separate readback byte limit")
			}
			snapshot, err := ParseAndVerifyTableJSON(raw, "zhlab-smoke", "zhlab-wg")
			if !tc.valid {
				if !errors.Is(err, ErrReadbackMismatch) || snapshot != nil {
					t.Fatalf("over-limit live set returned snapshot=%v, error=%v", snapshot != nil, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if snapshot.Live4Count != 2048 || snapshot.Live6Count != 2048 {
				t.Fatal("maximum live-set readback lost tuples")
			}
		})
	}
}

// P1-09 and AB-04: chunk boundaries must not bypass either output cap or
// replace the retained prefix after the subprocess writes beyond capacity.
func TestAB04_NFTOutputBufferBoundary(t *testing.T) {
	for _, limit := range []int{8192, 1048576} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			buffer := limitedBuffer{limit: limit}
			prefix := bytes.Repeat([]byte("a"), limit-1)
			for _, part := range [][]byte{prefix, []byte("b")} {
				if n, err := buffer.Write(part); n != len(part) || err != nil {
					t.Fatalf("bounded write returned n=%d, error=%v", n, err)
				}
			}
			if buffer.overflow || len(buffer.Bytes()) != limit {
				t.Fatal("exact output limit rejected")
			}
			if n, err := buffer.Write([]byte("c")); n != 1 || err != nil {
				t.Fatalf("overflow write returned n=%d, error=%v", n, err)
			}
			if !buffer.overflow || len(buffer.Bytes()) != limit || !bytes.Equal(buffer.Bytes()[:limit-1], prefix) || buffer.Bytes()[limit-1] != 'b' {
				t.Fatal("overflow was not detected or retained output changed")
			}
		})
	}
}
