package localapi

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

// AB-04: frame lengths are checked before reading or allocating the body;
// each P1-11 ceiling accepts its boundary and rejects the next byte.
func TestAB04_FrameReadCeilings(t *testing.T) {
	for _, tc := range []struct {
		name  string
		limit uint32
	}{
		{"request", MaxRequestBytes},
		{"response", MaxResponseBytes},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, extra := range []uint32{0, 1} {
				var header [4]byte
				binary.BigEndian.PutUint32(header[:], tc.limit+extra)
				input := bytes.NewReader(append(header[:], bytes.Repeat([]byte{'x'}, int(tc.limit+extra))...))
				body, err := ReadFrame(input, tc.limit)
				if extra == 0 {
					if err != nil || len(body) != int(tc.limit) || input.Len() != 0 {
						t.Fatalf("boundary frame: length=%d remaining=%d err=%v", len(body), input.Len(), err)
					}
				} else if !errors.Is(err, ErrFrameTooLarge) || body != nil || input.Len() != int(tc.limit+extra) {
					t.Fatalf("oversized frame read body: length=%d remaining=%d err=%v", len(body), input.Len(), err)
				}
			}
		})
	}
}
