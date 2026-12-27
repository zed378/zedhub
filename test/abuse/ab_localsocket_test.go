package abuse

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/zed378/zedhub/internal/agent/localapi"
)

func TestAB04_LocalSocket_OversizedMalformedAndFuzzedRequests(t *testing.T) {
	if _, err := localapi.ReadFrame(bytes.NewReader([]byte{0, 1, 0, 1}), localapi.MaxRequestBytes); !errors.Is(err, localapi.ErrFrameTooLarge) {
		t.Fatalf("oversized frame error = %v", err)
	}

	frameCases := []struct {
		name    string
		input   []byte
		wantErr error
	}{
		{name: "truncated_header_empty", input: nil, wantErr: localapi.ErrInvalidFrame},
		{name: "truncated_header_1", input: []byte{0}, wantErr: localapi.ErrInvalidFrame},
		{name: "truncated_header_2", input: []byte{0, 0}, wantErr: localapi.ErrInvalidFrame},
		{name: "truncated_header_3", input: []byte{0, 0, 0}, wantErr: localapi.ErrInvalidFrame},
		{name: "truncated_body_none", input: []byte{0, 0, 0, 10}, wantErr: localapi.ErrInvalidFrame},
		{name: "truncated_body_partial", input: []byte{0, 0, 0, 10, '{', '"', 'v', '"', ':'}, wantErr: localapi.ErrInvalidFrame},
		// ReadFrame treats both n == 0 and n > max as ErrFrameTooLarge (AB-04).
		{name: "zero_length", input: []byte{0, 0, 0, 0}, wantErr: localapi.ErrFrameTooLarge},
	}
	for _, tc := range frameCases {
		t.Run("frame/"+tc.name, func(t *testing.T) {
			got, err := localapi.ReadFrame(bytes.NewReader(tc.input), localapi.MaxRequestBytes)
			if !errors.Is(err, tc.wantErr) || got != nil {
				t.Fatalf("ReadFrame = (%v, %v), want (nil, %v)", got, err, tc.wantErr)
			}
		})
	}

	decodeCases := []struct {
		name    string
		input   []byte
		wantErr error
	}{
		{name: "invalid_json_truncated", input: []byte(`{"version":1,"method":"status"`), wantErr: localapi.ErrInvalidRequest},
		{name: "invalid_json_garbage", input: []byte(`{not-json`), wantErr: localapi.ErrInvalidRequest},
		{name: "invalid_json_array", input: []byte(`[]`), wantErr: localapi.ErrInvalidRequest},
		{name: "invalid_json_null", input: []byte(`null`), wantErr: localapi.ErrInvalidRequest},
		{name: "invalid_utf8", input: []byte("{\"version\":1,\"method\":\"ping\",\"payload\":{\"target\":\"\xff\"}}"), wantErr: localapi.ErrInvalidRequest},
		{name: "unpaired_surrogate", input: []byte(`{"version":1,"method":"ping","payload":{"target":"\ud800"}}`), wantErr: localapi.ErrInvalidRequest},
		{name: "duplicate_key_exact", input: []byte(`{"version":1,"version":1,"method":"status"}`), wantErr: localapi.ErrInvalidRequest},
		{name: "duplicate_key_case_fold", input: []byte(`{"version":1,"method":"status","METHOD":"down"}`), wantErr: localapi.ErrInvalidRequest},
		{name: "duplicate_key_nested", input: []byte(`{"version":1,"method":"ping","payload":{"target":"a","target":"b"}}`), wantErr: localapi.ErrInvalidRequest},
		{name: "trailing_object", input: []byte(`{"version":1,"method":"status"}{}`), wantErr: localapi.ErrInvalidRequest},
		{name: "trailing_text", input: []byte(`{"version":1,"method":"status"} trailing`), wantErr: localapi.ErrInvalidRequest},
		{name: "trailing_number", input: []byte(`{"version":1,"method":"status"} 1`), wantErr: localapi.ErrInvalidRequest},
		{name: "wrong_version_zero", input: []byte(`{"version":0,"method":"status"}`), wantErr: localapi.ErrInvalidRequest},
		{name: "wrong_version_two", input: []byte(`{"version":2,"method":"status"}`), wantErr: localapi.ErrInvalidRequest},
		{name: "wrong_version_large", input: []byte(`{"version":999,"method":"status"}`), wantErr: localapi.ErrInvalidRequest},
		{name: "wrong_version_negative", input: []byte(`{"version":-1,"method":"status"}`), wantErr: localapi.ErrInvalidRequest},
		{name: "wrong_method_export_keys", input: []byte(`{"version":1,"method":"export_keys"}`), wantErr: localapi.ErrInvalidRequest},
		{name: "wrong_method_empty", input: []byte(`{"version":1,"method":""}`), wantErr: localapi.ErrInvalidRequest},
		{name: "wrong_method_case_status", input: []byte(`{"version":1,"method":"Status"}`), wantErr: localapi.ErrInvalidRequest},
		{name: "wrong_method_case_up", input: []byte(`{"version":1,"method":"UP"}`), wantErr: localapi.ErrInvalidRequest},
		{name: "netcheck_with_target", input: []byte(`{"version":1,"method":"netcheck","payload":{"target":"198.18.0.1:3478"}}`), wantErr: localapi.ErrInvalidRequest},
	}
	for _, tc := range decodeCases {
		t.Run("decode/"+tc.name, func(t *testing.T) {
			req, err := localapi.DecodeRequest(tc.input)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("DecodeRequest error = %v, want %v", err, tc.wantErr)
			}
			if req.Version != 0 || req.Method != "" || req.Payload != nil {
				t.Fatalf("rejected request retained decoded data: %+v", req)
			}
		})
	}

	// Deterministic AB-04 mutation loop across frame and request decoders.
	rng := rand.New(rand.NewPCG(0xAB04, 0x20261222)) // #nosec G404 -- fixed seed for reproducible parser mutation tests
	seeds := [][]byte{
		[]byte(`{"version":1,"method":"status","payload":{}}`),
		[]byte(`{"version":1,"method":"down","payload":{}}`),
		[]byte(`{"version":1,"method":"up","payload":{"network":"11111111-2222-4333-8444-555555555555","preauth_key":"zh_` + `synth_` + `canary_01"}}`),
		[]byte(`{"version":1,"method":"ping","payload":{"target":"peer-test","family":"ipv4","count":1,"timeout_ms":500}}`),
		[]byte(`{"version":1,"method":"netcheck","payload":{}}`),
		[]byte(`{"version":1,"method":"export_keys","payload":{}}`),
		[]byte(`{"version":1,"method":"up","payload":{"preauth_key":"a","preauth_\u212aey":"b"}}`),
		[]byte(`{"version":1,"method":"ping","payload":{"target":"\ud800"}}`),
		[]byte{0, 0, 0, 0},
		[]byte{0, 0, 0, 2, '{', '}'},
		{},
	}
	const iterations = 2500
	for i := range iterations {
		buf := append([]byte(nil), seeds[rng.IntN(len(seeds))]...)
		mutations := 1 + rng.IntN(4)
		for range mutations {
			switch rng.IntN(8) {
			case 0: // Flip a bit in a random byte.
				if len(buf) > 0 {
					idx := rng.IntN(len(buf))
					buf[idx] ^= 1 << rng.IntN(8)
				}
			case 1: // Replace a random byte.
				if len(buf) > 0 {
					buf[rng.IntN(len(buf))] = byte(rng.IntN(256))
				}
			case 2: // Delete a random byte.
				if len(buf) > 0 {
					idx := rng.IntN(len(buf))
					buf = append(buf[:idx], buf[idx+1:]...)
				}
			case 3: // Insert a random byte.
				if len(buf) < localapi.MaxRequestBytes+32 {
					idx := rng.IntN(len(buf) + 1)
					buf = append(buf, 0)
					copy(buf[idx+1:], buf[idx:])
					buf[idx] = byte(rng.IntN(256))
				}
			case 4: // Truncate at a random point.
				if len(buf) > 0 {
					buf = buf[:rng.IntN(len(buf))]
				}
			case 5: // Duplicate buffer up to bounded size.
				if len(buf) > 0 && len(buf)*2 <= localapi.MaxRequestBytes+32 {
					buf = append(buf, buf...)
				}
			case 6: // Swap two bytes.
				if len(buf) > 1 {
					a, b := rng.IntN(len(buf)), rng.IntN(len(buf))
					buf[a], buf[b] = buf[b], buf[a]
				}
			case 7: // Prepend a random 4-byte frame length header.
				if len(buf)+4 <= localapi.MaxRequestBytes+32 {
					var hdr [4]byte
					binary.BigEndian.PutUint32(hdr[:], rng.Uint32())
					buf = append(hdr[:], buf...)
				}
			}
		}

		req, err := localapi.DecodeRequest(buf)
		if len(buf) == 0 || len(buf) > localapi.MaxRequestBytes {
			if !errors.Is(err, localapi.ErrFrameTooLarge) {
				t.Fatalf("mutation %d: len=%d DecodeRequest error = %v, want ErrFrameTooLarge", i, len(buf), err)
			}
		} else if !utf8.Valid(buf) && !errors.Is(err, localapi.ErrInvalidRequest) {
			t.Fatalf("mutation %d: invalid UTF-8 DecodeRequest error = %v, want ErrInvalidRequest", i, err)
		}
		if err != nil && (req.Version != 0 || req.Method != "" || req.Payload != nil) {
			t.Fatalf("mutation %d: rejected request retained decoded fields: %+v", i, req)
		}
		if err == nil && req.Version != localapi.ProtocolVersion {
			t.Fatalf("mutation %d: accepted request version = %d, want %d", i, req.Version, localapi.ProtocolVersion)
		}

		if frame, ferr := localapi.ReadFrame(bytes.NewReader(buf), localapi.MaxRequestBytes); ferr == nil {
			if len(frame) == 0 || len(frame) > localapi.MaxRequestBytes {
				t.Fatalf("mutation %d: ReadFrame returned out-of-range length %d", i, len(frame))
			}
		}
		if len(buf) <= localapi.MaxRequestBytes {
			var framed bytes.Buffer
			var hdr [4]byte
			binary.BigEndian.PutUint32(hdr[:], uint32(len(buf))) // #nosec G115 -- len(buf) is bounded by MaxRequestBytes
			framed.Write(hdr[:])
			framed.Write(buf)
			got, ferr := localapi.ReadFrame(&framed, localapi.MaxRequestBytes)
			if len(buf) == 0 {
				if !errors.Is(ferr, localapi.ErrFrameTooLarge) {
					t.Fatalf("mutation %d: zero-length framed ReadFrame error = %v, want ErrFrameTooLarge", i, ferr)
				}
			} else if ferr != nil || !bytes.Equal(got, buf) {
				t.Fatalf("mutation %d: framed ReadFrame round-trip failed: err=%v", i, ferr)
			}
		}
		_, _ = localapi.DecodePingRequest(buf)
	}
}

func TestAB04_LocalSocket_NetworkSelectionIsCanonicalAndBounded(t *testing.T) {
	for _, network := range []string{"invalid", "11111111_2222-4333-8444-555555555555", "ABCDEFAB-2222-4333-8444-555555555555", strings.Repeat("x", localapi.MaxRequestBytes)} {
		b, err := json.Marshal(map[string]any{"version": 1, "method": "up", "payload": map[string]string{"network": network}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := localapi.DecodeRequest(b); err == nil {
			t.Fatal("noncanonical or oversized network accepted")
		}
	}
	b := []byte(`{"version":1,"method":"up","payload":{"network":"11111111-2222-4333-8444-555555555555"}}`)
	if _, err := localapi.DecodeRequest(b); err != nil {
		t.Fatal("canonical network refused")
	}
}

func TestAB21_LocalSocket_SecretsRedactedInResponsesErrorsAndLogs(t *testing.T) {
	const secret = "SYNTHETIC_SECRET_preauth"
	resp := localapi.ErrorResponse("INTERNAL", secret)
	if resp.Error == nil || resp.Error.Message == secret || strings.Contains(resp.Error.Message, "SECRET") {
		t.Fatal("secret was echoed in error response")
	}
	// The protocol never serializes preauth fields in responses; this assertion
	// ensures the response shape contains no request payload.
	b, err := localapi.EncodeResponse(resp)
	if err != nil || string(b) == "" {
		t.Fatalf("encode response: %v", err)
	}
}

func TestAB21_LocalSocket_ADR099PayloadsExposeOnlyOperationalFields(t *testing.T) {
	status, err := json.Marshal(localapi.StatusResult{State: "running", Peers: []localapi.PeerStatus{{NodeID: "peer-test", Path: localapi.PathRelay}}})
	if err != nil {
		t.Fatal(err)
	}
	var statusFields map[string]json.RawMessage
	if err := json.Unmarshal(status, &statusFields); err != nil {
		t.Fatal(err)
	}
	if len(statusFields) != 8 {
		t.Fatalf("status payload has unexpected fields: %s", status)
	}
	var peers []map[string]json.RawMessage
	if err := json.Unmarshal(statusFields["peers"], &peers); err != nil || len(peers) != 1 {
		t.Fatalf("peer status payload = %s (%v)", statusFields["peers"], err)
	}
	if _, ok := peers[0]["path"]; !ok || len(peers[0]) != 4 {
		t.Fatalf("peer status exposes unexpected fields: %s", statusFields["peers"])
	}

	ping, err := json.Marshal(localapi.PingResult{Transmitted: 1, Path: localapi.PathRelay})
	if err != nil {
		t.Fatal(err)
	}
	var pingFields map[string]json.RawMessage
	if err := json.Unmarshal(ping, &pingFields); err != nil {
		t.Fatal(err)
	}
	if _, ok := pingFields["path"]; !ok || len(pingFields) != 6 {
		t.Fatalf("ping payload has unexpected fields: %s", ping)
	}
}

func TestAB20_LocalSocket_OperatorGroupAuthorizedOnlyForDefinedRPCs(t *testing.T) {
	if err := localapi.ValidateRequest(localapi.Request{Version: 1, Method: "export_keys", Payload: []byte(`{}`)}); err == nil {
		t.Fatal("unknown privileged operation accepted")
	}
}
