package localapi

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestMetricsRequestHasNoPayloadFields(t *testing.T) {
	for _, raw := range []string{`{"version":1,"method":"metrics"}`, `{"version":1,"method":"metrics","payload":{}}`} {
		if _, err := DecodeRequest([]byte(raw)); err != nil {
			t.Fatal("metrics request rejected")
		}
	}
	for _, payload := range []string{`{"target":"marked"}`, `{"text":"marked"}`, `null`, `[]`, `{"unknown":null}`} {
		if _, err := DecodeRequest([]byte(`{"version":1,"method":"metrics","payload":` + payload + `}`)); err == nil {
			t.Fatal("metrics accepted payload fields or a non-object")
		}
	}
}

func TestLargestMetricsTextFitsEscapedResponse(t *testing.T) {
	// AB-04: six JSON bytes per input byte also covers escaping beyond printable text.
	want := strings.Repeat("\x00", 64<<10)
	payload, err := json.Marshal(MetricsResult{Text: want})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := EncodeResponse(Response{OK: true, Payload: payload})
	if err != nil || len(wire) > MaxResponseBytes {
		t.Fatal("maximum escaped metrics text exceeds response limit")
	}
	var framed bytes.Buffer
	if err := WriteFrame(&framed, wire, MaxResponseBytes); err != nil {
		t.Fatal(err)
	}
	read, err := ReadFrame(&framed, MaxResponseBytes)
	var resp Response
	var result MetricsResult
	if err != nil || json.Unmarshal(read, &resp) != nil || json.Unmarshal(resp.Payload, &result) != nil || result.Text != want {
		t.Fatal("maximum metrics text did not survive framing")
	}
}
