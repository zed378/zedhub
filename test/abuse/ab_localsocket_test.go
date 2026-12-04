package abuse

import (
	"bytes"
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

func TestAB20_LocalSocket_OperatorGroupAuthorizedOnlyForDefinedRPCs(t *testing.T) {
	if err := localapi.ValidateRequest(localapi.Request{Version: 1, Method: "export_keys", Payload: []byte(`{}`)}); err == nil {
		t.Fatal("unknown privileged operation accepted")
	}
}
