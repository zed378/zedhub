package relaytoken

import (
	"bytes"
	"testing"
)

func FuzzParseRelayToken(f *testing.F) {
	priv, _, keyID := syntheticKeyPair(0x91)

	vec1 := baseClaims(keyID, 0x10)
	if tok, err := vec1.Sign(priv); err == nil {
		if wire, ok := tok.Bytes(); ok {
			f.Add(wire)
			f.Add(wire[:len(wire)-1])
			f.Add(append(append([]byte(nil), wire...), 0x00))
		}
	}

	vecMin := baseClaims(keyID, 0x11)
	vecMin.ControllerID = "a"
	if tok, err := vecMin.Sign(priv); err == nil {
		if wire, ok := tok.Bytes(); ok {
			f.Add(wire)
		}
	}

	f.Add([]byte{})
	f.Add(make([]byte, MaxWireBytes+1))

	f.Fuzz(func(t *testing.T, raw []byte) {
		parsed, err := Parse(raw)
		if err != nil {
			if err != ErrMalformed {
				t.Fatalf("unexpected error type: %v", err)
			}
			return
		}
		if len(raw) < MinWireBytes || len(raw) > MaxWireBytes {
			t.Fatalf("accepted out-of-range wire len %d", len(raw))
		}
		encoded, err := parsed.Claims.Encode()
		if err != nil {
			t.Fatalf("accepted claims failed re-encode: %v", err)
		}
		if !bytes.Equal(encoded, parsed.Payload) {
			t.Fatalf("re-encoded payload differed from parsed payload")
		}
		if !bytes.Equal(raw[2:len(raw)-SignatureSize], parsed.Payload) {
			t.Fatalf("parsed payload differed from raw wire slice")
		}
	})
}
