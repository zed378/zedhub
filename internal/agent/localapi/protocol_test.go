package localapi

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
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
