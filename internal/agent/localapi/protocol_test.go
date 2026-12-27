package localapi

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"testing"
	"unicode/utf8"
)

type shortFrameWriter struct {
	calls, failAt int
	err           error
}

func (w *shortFrameWriter) Write(p []byte) (int, error) {
	w.calls++
	if w.calls == w.failAt {
		return len(p) - 1, w.err
	}
	return len(p), nil
}

func TestWriteFrameStopsOnShortWrite(t *testing.T) {
	for _, failAt := range []int{1, 2} {
		for _, cause := range []error{nil, io.ErrClosedPipe} {
			w := &shortFrameWriter{failAt: failAt, err: cause}
			want := cause
			if want == nil {
				want = io.ErrShortWrite
			}
			err := WriteFrame(w, []byte(`{}`), 0)
			if !errors.Is(err, want) || w.calls != failAt {
				t.Errorf("write %d: got (%v, %d calls), want (%v, %d calls)", failAt, err, w.calls, want, failAt)
			}
		}
	}
}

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
	if _, err := DecodeRequest([]byte(`{"version":1,"method":"netcheck"}`)); err != nil {
		t.Fatalf("netcheck error = %v", err)
	}
	// AB-07: a caller cannot name a target.
	if _, err := DecodeRequest([]byte(`{"version":1,"method":"netcheck","payload":{"target":"198.18.0.1:3478"}}`)); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("netcheck with a target: %v", err)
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

func TestADR099StatusResultUsesSharedWireNames(t *testing.T) {
	result := StatusResult{
		State:               "running",
		ControllerConnected: true,
		NodeID:              "node-test",
		NetworkID:           "network-test",
		Addresses:           []string{"100.64.0.1"},
		GateOpen:            true,
		LeaseExpires:        123,
		Peers: []PeerStatus{{
			NodeID:        "peer-test",
			Addresses:     []string{"100.64.0.2"},
			LastHandshake: 0,
		}},
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &fields); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"state", "controllerConnected", "nodeID", "networkID", "addresses", "gateOpen", "leaseExpires", "peers"} {
		if _, ok := fields[key]; !ok {
			t.Errorf("status result missing shared wire field %q: %s", key, encoded)
		}
	}
	if _, ok := fields["controller_connected"]; ok {
		t.Fatalf("status result used non-shared wire name: %s", encoded)
	}
	var peers []map[string]json.RawMessage
	if err := json.Unmarshal(fields["peers"], &peers); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"nodeID", "addresses", "lastHandshake"} {
		if _, ok := peers[0][key]; !ok {
			t.Errorf("peer status missing shared wire field %q: %s", key, encoded)
		}
	}

	ping, err := json.Marshal(PingResult{Transmitted: 3, Received: 2, RTTMinMS: 1, RTTAvgMS: 2, RTTMaxMS: 3})
	if err != nil {
		t.Fatal(err)
	}
	fields = nil
	if err := json.Unmarshal(ping, &fields); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"transmitted", "received", "rttMinMs", "rttAvgMs", "rttMaxMs"} {
		if _, ok := fields[key]; !ok {
			t.Errorf("ping result missing shared wire field %q: %s", key, ping)
		}
	}
}

func TestADR099PingRequestFamilyDefaultsAndValidates(t *testing.T) {
	request, err := DecodePingRequest([]byte(`{"target":"peer-test"}`))
	if err != nil {
		t.Fatal(err)
	}
	if request.Family != "ipv4" {
		t.Fatalf("default family = %q, want ipv4", request.Family)
	}
	request, err = DecodePingRequest([]byte(`{"target":"peer-test","family":"ipv6"}`))
	if err != nil || request.Family != "ipv6" {
		t.Fatalf("IPv6 request = %+v, %v", request, err)
	}
	if _, err := DecodePingRequest([]byte(`{"target":"peer-test","family":"ethernet"}`)); err == nil {
		t.Fatal("unsupported address family accepted")
	}
	if _, err := DecodePingRequest(bytes.Repeat([]byte{' '}, MaxRequestBytes+1)); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("oversized ping payload error = %v", err)
	}
}

func FuzzLocalSocketDecode(f *testing.F) {
	f.Add([]byte(`{"version":1,"method":"status","METHOD":"down","payload":{}}`))
	f.Add([]byte(`{"version":1,"method":"up","payload":{"preauth_key":"first","preauth_\u212aey":"second"}}`))
	f.Add([]byte(`{"version":1,"method":"ping","payload":{"target":"\ud800"}}`))
	f.Add([]byte(`{"version":1,"method":"ping","payload":{"target":"\ud83d\ude00"}}`))
	f.Add([]byte("{\"version\":1,\"method\":\"ping\",\"payload\":{\"target\":\"\xff\"}}"))
	f.Add([]byte(`{"version":1,"method":"up","payload":{"abandon_pending":true}}`))
	f.Add([]byte(`{"version":1,"method":"up","payload":{"abandon_pending":"true"}}`))
	f.Add([]byte(`{"version":1,"method":"up","payload":{"network":"11111111-2222-4333-8444-555555555555"}}`))
	f.Add([]byte(`{"version":1,"method":"up","payload":{"network":"INVALID","preauth_key":"SYNTHETIC_SECRET_test"}}`))
	f.Add([]byte(`{"version":1,"method":"status","payload":{}}`))
	f.Add([]byte{0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		req, err := DecodeRequest(data)
		if len(data) == 0 || len(data) > MaxRequestBytes {
			if !errors.Is(err, ErrFrameTooLarge) {
				t.Fatal("request size limit bypassed")
			}
		} else if !utf8.Valid(data) && err != ErrInvalidRequest {
			t.Fatal("malformed UTF-8 was not rejected with a fixed error")
		}
		if err != nil && (req.Version != 0 || req.Method != "" || req.Payload != nil) {
			t.Fatal("rejected request retained decoded data")
		}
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

func TestAB04_UpNetworkCanonicalValidation(t *testing.T) {
	for _, tc := range []struct {
		network string
		valid   bool
	}{
		{"", true}, {"11111111-2222-4333-8444-555555555555", true},
		{"abcdefab-2222-4333-8444-555555555555", true},
		{"ABCDEFAB-2222-4333-8444-555555555555", false},
		{"00000000-0000-0000-0000-000000000000", true},
		{"11111111222243338444555555555555", false},
		{"{11111111-2222-4333-8444-555555555555}", false},
		{"11111111-2222-4333-8444-55555555555g", false},
		{" 11111111-2222-4333-8444-555555555555", false},
	} {
		body, err := json.Marshal(map[string]any{"version": 1, "method": "up", "payload": map[string]string{"network": tc.network}})
		if err != nil {
			t.Fatal(err)
		}
		req, err := DecodeRequest(body)
		if (err == nil) != tc.valid {
			t.Errorf("network valid=%v: %v", tc.valid, err)
		}
		if err == nil {
			var fields map[string]string
			if json.Unmarshal(req.Payload, &fields) != nil || fields["network"] != tc.network {
				t.Fatal("network binding changed")
			}
		}
	}
	if _, err := DecodeRequest([]byte(`{"version":1,"method":"up","payload":{"network":"11111111-2222-4333-8444-555555555555","network":"11111111-2222-4333-8444-555555555555"}}`)); err == nil {
		t.Fatal("duplicate network accepted")
	}
}

type retainedReadBuffer struct {
	r     *bytes.Reader
	body  []byte
	calls int
}

func (r *retainedReadBuffer) Read(b []byte) (int, error) {
	r.calls++
	if r.calls == 2 {
		r.body = b
	}
	return r.r.Read(b)
}

func TestAB21_PartialFrameBufferErased(t *testing.T) {
	r := &retainedReadBuffer{r: bytes.NewReader([]byte{0, 0, 0, 8, 's', 'e', 'c'})}
	if body, err := ReadFrame(r, MaxRequestBytes); err == nil || body != nil {
		t.Fatal("partial frame accepted or returned partial data")
	}
	// AB-21: prove the assertion below observes the allocated request buffer.
	if len(r.body) != 8 || r.r.Len() != 0 {
		t.Fatal("partial-frame fixture did not exercise the body read")
	}
	for _, b := range r.body {
		if b != 0 {
			t.Fatal("partial request buffer retained after read failure")
		}
	}
}
