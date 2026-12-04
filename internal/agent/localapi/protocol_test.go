package localapi

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func TestFrameBoundsAndStrictJSON(t *testing.T) {
	if _, err := ReadFrame(bytes.NewReader([]byte{0, 1, 0, 0}), 64); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("oversized frame error = %v", err)
	}
	if _, err := DecodeRequest([]byte(`{"version":1,"method":"status","extra":true}`)); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("unknown field error = %v", err)
	}
	if _, err := DecodeRequest([]byte(`{"version":1,"method":"status"}{}`)); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("trailing JSON error = %v", err)
	}
	for _, input := range []string{
		`{"version":1,"version":1,"method":"status"}`,
		`{"version":1,"method":"ping","payload":{"target":"a","target":"b"}}`,
	} {
		if _, err := DecodeRequest([]byte(input)); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("duplicate JSON field accepted: %s: %v", input, err)
		}
	}
	if _, err := DecodeRequest([]byte(`{"version":1,"method":"netcheck"}`)); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("netcheck error = %v", err)
	}
}

func TestRequestPayloadBounds(t *testing.T) {
	if err := ValidateRequest(Request{Version: 1, Method: "ping", Payload: []byte(`{"target":"x","count":21}`)}); err == nil {
		t.Fatal("accepted count above bound")
	}
	if err := ValidateRequest(Request{Version: 1, Method: "up", Payload: []byte(`{"preauth_key":"` + string(bytes.Repeat([]byte{'x'}, MaxPreauthKeyBytes+1)) + `"}`)}); err == nil {
		t.Fatal("accepted oversized preauth key")
	}
}

func FuzzLocalSocketDecode(f *testing.F) {
	f.Add([]byte(`{"version":1,"method":"status","payload":{}}`))
	f.Add([]byte{0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = DecodeRequest(data)
		if len(data) <= MaxRequestBytes {
			var framed bytes.Buffer
			var hdr [4]byte
			binary.BigEndian.PutUint32(hdr[:], uint32(len(data)))
			framed.Write(hdr[:])
			framed.Write(data)
			_, _ = ReadFrame(&framed, MaxRequestBytes)
		}
	})
}
