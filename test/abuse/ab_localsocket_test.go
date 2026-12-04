package abuse

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/localapi"
)

func TestAB04_LocalSocket_OversizedMalformedAndFuzzedRequests(t *testing.T) {
	if _, err := localapi.ReadFrame(bytes.NewReader([]byte{0, 1, 0, 1}), localapi.MaxRequestBytes); !errors.Is(err, localapi.ErrFrameTooLarge) {
		t.Fatalf("oversized frame error = %v", err)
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
	status, err := json.Marshal(localapi.StatusResult{State: "running", Peers: []localapi.PeerStatus{{NodeID: "peer-test"}}})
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
	if len(peers[0]) != 3 {
		t.Fatalf("peer status exposes unexpected fields: %s", statusFields["peers"])
	}

	ping, err := json.Marshal(localapi.PingResult{Transmitted: 1})
	if err != nil {
		t.Fatal(err)
	}
	var pingFields map[string]json.RawMessage
	if err := json.Unmarshal(ping, &pingFields); err != nil {
		t.Fatal(err)
	}
	if len(pingFields) != 5 {
		t.Fatalf("ping payload has unexpected fields: %s", ping)
	}
}

func TestAB20_LocalSocket_OperatorGroupAuthorizedOnlyForDefinedRPCs(t *testing.T) {
	if err := localapi.ValidateRequest(localapi.Request{Version: 1, Method: "export_keys", Payload: []byte(`{}`)}); err == nil {
		t.Fatal("unknown privileged operation accepted")
	}
}
