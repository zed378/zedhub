package localapi

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

// TestAB04_LimitFrameBoundaries verifies ReadFrame and WriteFrame accept payloads at
// their exact byte limits and reject limit+1 with ErrFrameTooLarge (P1-11, AB-04).
func TestAB04_LimitFrameBoundaries(t *testing.T) {
	makeFramed := func(n int) []byte {
		b := make([]byte, 4+n)
		binary.BigEndian.PutUint32(b[:4], uint32(n))
		return b
	}
	got, err := ReadFrame(bytes.NewReader(makeFramed(MaxRequestBytes)), MaxRequestBytes)
	if err != nil || len(got) != MaxRequestBytes {
		t.Fatalf("ReadFrame(MaxRequestBytes) = (len=%d err=%v)", len(got), err)
	}
	if _, err := ReadFrame(bytes.NewReader(makeFramed(MaxRequestBytes+1)), MaxRequestBytes); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("ReadFrame(MaxRequestBytes+1) err = %v, want ErrFrameTooLarge", err)
	}

	var buf bytes.Buffer
	if err := WriteFrame(&buf, make([]byte, MaxResponseBytes), MaxResponseBytes); err != nil {
		t.Fatalf("WriteFrame(MaxResponseBytes) failed: %v", err)
	}
	if err := WriteFrame(&buf, make([]byte, MaxResponseBytes+1), MaxResponseBytes); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("WriteFrame(MaxResponseBytes+1) err = %v, want ErrFrameTooLarge", err)
	}
}

// TestAB04_LimitDecodeRequestAndPingByteBoundaries verifies DecodeRequest and
// DecodePingRequest accept valid JSON padded to MaxRequestBytes and reject
// MaxRequestBytes+1 with ErrFrameTooLarge (P1-11, AB-04).
func TestAB04_LimitDecodeRequestAndPingByteBoundaries(t *testing.T) {
	const reqBase = `{"version":1,"method":"status","payload":{}}`
	reqAtLimit := []byte(reqBase + strings.Repeat(" ", MaxRequestBytes-len(reqBase)))
	if _, err := DecodeRequest(reqAtLimit); err != nil {
		t.Fatalf("DecodeRequest rejected valid JSON at MaxRequestBytes: %v", err)
	}
	if _, err := DecodeRequest(append(bytes.Clone(reqAtLimit), ' ')); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("DecodeRequest at MaxRequestBytes+1 err = %v, want ErrFrameTooLarge", err)
	}

	const pingBase = `{"target":"peer-1"}`
	pingAtLimit := []byte(pingBase + strings.Repeat(" ", MaxRequestBytes-len(pingBase)))
	if _, err := DecodePingRequest(pingAtLimit); err != nil {
		t.Fatalf("DecodePingRequest rejected valid JSON at MaxRequestBytes: %v", err)
	}
	if _, err := DecodePingRequest(append(bytes.Clone(pingAtLimit), ' ')); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("DecodePingRequest at MaxRequestBytes+1 err = %v, want ErrFrameTooLarge", err)
	}
}

// TestAB04_LimitFieldBoundaries checks exact limit and limit+1 for
// MaxPeerSelectorBytes, MaxControllerURLBytes, MaxPreauthKeyBytes, and the
// hardcoded ping count/timeout bounds (P1-11, ADR-099, AB-04).
func TestAB04_LimitFieldBoundaries(t *testing.T) {
	// Peer selector.
	if _, err := DecodePingRequest([]byte(`{"target":"` + strings.Repeat("p", MaxPeerSelectorBytes) + `"}`)); err != nil {
		t.Fatalf("DecodePingRequest rejected target at MaxPeerSelectorBytes: %v", err)
	}
	if _, err := DecodePingRequest([]byte(`{"target":"` + strings.Repeat("p", MaxPeerSelectorBytes+1) + `"}`)); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("DecodePingRequest accepted target at MaxPeerSelectorBytes+1: %v", err)
	}

	// Hardcoded ping count (20) and timeout_ms (100..10000) bounds in protocol.go:247.
	if _, err := DecodePingRequest([]byte(`{"target":"peer-1","count":20,"timeout_ms":10000}`)); err != nil {
		t.Fatalf("DecodePingRequest rejected count=20 timeout_ms=10000: %v", err)
	}
	if _, err := DecodePingRequest([]byte(`{"target":"peer-1","count":21}`)); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("DecodePingRequest accepted count=21: %v", err)
	}
	if _, err := DecodePingRequest([]byte(`{"target":"peer-1","timeout_ms":10001}`)); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("DecodePingRequest accepted timeout_ms=10001: %v", err)
	}

	// Up controller_url.
	const urlPrefix = "https://"
	urlAtLimit := urlPrefix + strings.Repeat("a", MaxControllerURLBytes-len(urlPrefix))
	if err := ValidateRequest(Request{Version: ProtocolVersion, Method: "up", Payload: []byte(`{"controller_url":"` + urlAtLimit + `"}`)}); err != nil {
		t.Fatalf("ValidateRequest rejected controller_url at MaxControllerURLBytes: %v", err)
	}
	if err := ValidateRequest(Request{Version: ProtocolVersion, Method: "up", Payload: []byte(`{"controller_url":"` + urlAtLimit + `a"}`)}); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("ValidateRequest at MaxControllerURLBytes+1 err = %v, want ErrFrameTooLarge", err)
	}

	// Up preauth_key (synthetic value built with split prefix).
	prefix := "zh" + "pa_"
	keyAtLimit := prefix + strings.Repeat("k", MaxPreauthKeyBytes-len(prefix))
	if err := ValidateRequest(Request{Version: ProtocolVersion, Method: "up", Payload: []byte(`{"preauth_key":"` + keyAtLimit + `"}`)}); err != nil {
		t.Fatalf("ValidateRequest rejected preauth_key at MaxPreauthKeyBytes: %v", err)
	}
	if err := ValidateRequest(Request{Version: ProtocolVersion, Method: "up", Payload: []byte(`{"preauth_key":"` + keyAtLimit + `k"}`)}); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("ValidateRequest at MaxPreauthKeyBytes+1 err = %v, want ErrFrameTooLarge", err)
	}
}

// TestAB04_LimitEncodeResponseByteBoundary verifies EncodeResponse accepts an encoded
// JSON response of exactly MaxResponseBytes and rejects MaxResponseBytes+1 (P1-11, AB-04).
func TestAB04_LimitEncodeResponseByteBoundary(t *testing.T) {
	probe, err := EncodeResponse(Response{Version: ProtocolVersion, OK: true, Payload: []byte(`{"s":""}`)})
	if err != nil {
		t.Fatal(err)
	}
	padLen := MaxResponseBytes - len(probe)
	atLimit := []byte(`{"s":"` + strings.Repeat("x", padLen) + `"}`)
	enc, err := EncodeResponse(Response{Version: ProtocolVersion, OK: true, Payload: atLimit})
	if err != nil || len(enc) != MaxResponseBytes {
		t.Fatalf("EncodeResponse(MaxResponseBytes) = (len=%d err=%v)", len(enc), err)
	}
	over := []byte(`{"s":"` + strings.Repeat("x", padLen+1) + `"}`)
	if _, err := EncodeResponse(Response{Version: ProtocolVersion, OK: true, Payload: over}); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("EncodeResponse(MaxResponseBytes+1) err = %v, want ErrFrameTooLarge", err)
	}
}
