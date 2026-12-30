package localapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
)

// AB-04: fuzz the raw frame header too, before any payload allocation.
func FuzzLocalFrameHeader(f *testing.F) {
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{255, 255, 255, 255})
	f.Add([]byte{0, 0, 0, 2, '{', '}'})
	f.Fuzz(func(t *testing.T, data []byte) {
		body, err := ReadFrame(bytes.NewReader(data), MaxRequestBytes)
		if err == nil && (len(body) == 0 || len(body) > MaxRequestBytes) {
			t.Fatal("frame bound bypassed")
		}
	})
}

func FuzzLocalMetricsPayload(f *testing.F) {
	for _, seed := range []string{`{}`, `{"target":"marked"}`, `null`, `[]`, `{"text":"a","text":"b"}`} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, payload []byte) {
		if len(payload) > MaxRequestBytes {
			return
		}
		err := ValidateRequest(Request{Version: ProtocolVersion, Method: "metrics", Payload: payload})
		if err == nil {
			var fields map[string]json.RawMessage
			if len(payload) != 0 && (json.Unmarshal(payload, &fields) != nil || fields == nil || len(fields) != 0) {
				t.Fatal("metrics accepted fields or a non-object")
			}
		}
	})
}

// AB-04: exercise the payload decoder independently of the envelope decoder.
func FuzzLocalPingPayload(f *testing.F) {
	for _, seed := range []string{`{"target":"100.64.0.2"}`, `{"target":"fd00::2","family":"ipv6"}`, `{"target":"x","target":"y"}`, `null`, `{"target":"x","count":21}`} {
		f.Add([]byte(seed))
	}
	f.Add(bytes.Repeat([]byte{' '}, MaxRequestBytes+1))
	f.Fuzz(func(t *testing.T, data []byte) {
		req, err := DecodePingRequest(data)
		if len(data) > MaxRequestBytes && !errors.Is(err, ErrFrameTooLarge) {
			t.Fatal("oversize ping payload accepted")
		}
		if err != nil {
			return
		}
		encoded, err := json.Marshal(req)
		if err != nil {
			t.Fatal("accepted payload cannot be encoded")
		}
		again, err := DecodePingRequest(encoded)
		if err != nil || again != req {
			t.Fatal("accepted payload does not round trip")
		}
	})
}
