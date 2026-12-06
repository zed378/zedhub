package localapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
)

// AB-04/AB-21, ADR-117: exercise abandonment through the bounded public
// decoder, including duplicate/type rejection and preservation on re-encoding.
func FuzzLocalUpEnvelope(f *testing.F) {
	for _, seed := range []string{
		`{"version":1,"method":"up","payload":{"abandon_pending":true}}`,
		`{"version":1,"method":"up","payload":{"abandon_pending":false}}`,
		`{"version":1,"method":"up","payload":{"abandon_pending":"true"}}`,
		`{"version":1,"method":"up","payload":{"abandon_pending":true,"abandon_pending":false}}`,
		`{"version":1,"method":"up","payload":{"unexpected":true}}`,
		`{"version":1,"method":"up","payload":{}}`,
		`null`,
	} {
		f.Add([]byte(seed))
	}
	f.Add(bytes.Repeat([]byte{' '}, MaxRequestBytes+1))
	f.Fuzz(func(t *testing.T, data []byte) {
		req, err := DecodeRequest(data)
		if len(data) > MaxRequestBytes && !errors.Is(err, ErrFrameTooLarge) {
			t.Fatal("request size bound bypassed")
		}
		if err != nil || req.Method != "up" {
			return
		}
		var up UpRequest
		payload := req.Payload
		if len(payload) == 0 {
			payload = json.RawMessage(`{}`)
		}
		if err := decodePayload(payload, &up); err != nil {
			t.Fatal("accepted up payload cannot decode")
		}
		if len(up.ControllerURL) > MaxControllerURLBytes || len(up.PreauthKey) > MaxPreauthKeyBytes {
			t.Fatal("up field bound bypassed")
		}
		encoded, err := json.Marshal(req)
		if err != nil {
			t.Fatal("accepted envelope cannot encode")
		}
		// AB-04: JSON escaping may expand a valid input beyond the wire cap.
		// Only envelopes that still fit can be decoded on a second trip.
		if len(encoded) > MaxRequestBytes {
			return
		}
		again, err := DecodeRequest(encoded)
		if err != nil {
			t.Fatal("accepted envelope does not round trip")
		}
		var back UpRequest
		if len(again.Payload) == 0 {
			again.Payload = json.RawMessage(`{}`)
		}
		if decodePayload(again.Payload, &back) != nil || back != up {
			t.Fatal("up fields changed on round trip")
		}
	})
}
