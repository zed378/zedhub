package localapi

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/diag"
)

func TestUpRequestReauthValidation(t *testing.T) {
	oversized := strings.Repeat("x", MaxPreauthKeyBytes+1)
	for _, tc := range []struct {
		name    string
		body    string
		wantErr error
	}{
		{"reauth-login", `{"version":1,"method":"up","payload":{"reauth":true,"login":true}}`, nil},
		{"reauth-login-new-code", `{"version":1,"method":"up","payload":{"reauth":true,"login":true,"new_code":true}}`, nil},
		{"reauth-preauth-key", `{"version":1,"method":"up","payload":{"reauth":true,"preauth_key":"synthetic"}}`, nil},
		{"rotate-key-only", `{"version":1,"method":"up","payload":{"rotate_key":true}}`, nil},
		{"false-flags-keep-normal-up", `{"version":1,"method":"up","payload":{"reauth":false,"rotate_key":false,"controller_url":"https://controller.example","network":"11111111-1111-4111-8111-111111111111"}}`, nil},
		{"reauth-alone", `{"version":1,"method":"up","payload":{"reauth":true}}`, ErrInvalidRequest},
		{"reauth-new-code-only", `{"version":1,"method":"up","payload":{"reauth":true,"new_code":true}}`, ErrInvalidRequest},
		{"reauth-key-and-new-code", `{"version":1,"method":"up","payload":{"reauth":true,"preauth_key":"synthetic","new_code":true}}`, ErrInvalidRequest},
		{"reauth-login-and-key", `{"version":1,"method":"up","payload":{"reauth":true,"login":true,"preauth_key":"synthetic"}}`, ErrInvalidRequest},
		{"reauth-and-rotate-key", `{"version":1,"method":"up","payload":{"reauth":true,"rotate_key":true}}`, ErrInvalidRequest},
		{"reauth-login-with-controller", `{"version":1,"method":"up","payload":{"reauth":true,"login":true,"controller_url":"https://controller.example"}}`, ErrInvalidRequest},
		{"reauth-login-with-network", `{"version":1,"method":"up","payload":{"reauth":true,"login":true,"network":"11111111-1111-4111-8111-111111111111"}}`, ErrInvalidRequest},
		{"reauth-login-with-abandon", `{"version":1,"method":"up","payload":{"reauth":true,"login":true,"abandon_pending":true}}`, ErrInvalidRequest},
		{"reauth-key-with-controller", `{"version":1,"method":"up","payload":{"reauth":true,"preauth_key":"synthetic","controller_url":"https://controller.example"}}`, ErrInvalidRequest},
		{"reauth-key-with-network", `{"version":1,"method":"up","payload":{"reauth":true,"preauth_key":"synthetic","network":"11111111-1111-4111-8111-111111111111"}}`, ErrInvalidRequest},
		{"reauth-key-with-abandon", `{"version":1,"method":"up","payload":{"reauth":true,"preauth_key":"synthetic","abandon_pending":true}}`, ErrInvalidRequest},
		{"rotate-key-with-preauth", `{"version":1,"method":"up","payload":{"rotate_key":true,"preauth_key":"synthetic"}}`, ErrInvalidRequest},
		{"rotate-key-with-login", `{"version":1,"method":"up","payload":{"rotate_key":true,"login":true}}`, ErrInvalidRequest},
		{"rotate-key-with-new-code", `{"version":1,"method":"up","payload":{"rotate_key":true,"new_code":true}}`, ErrInvalidRequest},
		{"rotate-key-with-controller", `{"version":1,"method":"up","payload":{"rotate_key":true,"controller_url":"https://controller.example"}}`, ErrInvalidRequest},
		{"rotate-key-with-network", `{"version":1,"method":"up","payload":{"rotate_key":true,"network":"11111111-1111-4111-8111-111111111111"}}`, ErrInvalidRequest},
		{"rotate-key-with-abandon", `{"version":1,"method":"up","payload":{"rotate_key":true,"abandon_pending":true}}`, ErrInvalidRequest},
		{"reauth-string-type", `{"version":1,"method":"up","payload":{"reauth":"true","login":true}}`, ErrInvalidRequest},
		{"rotate-key-string-type", `{"version":1,"method":"up","payload":{"rotate_key":"true"}}`, ErrInvalidRequest},
		{"duplicate-reauth", `{"version":1,"method":"up","payload":{"reauth":true,"reauth":false,"login":true}}`, ErrInvalidRequest},
		{"duplicate-rotate-key", `{"version":1,"method":"up","payload":{"rotate_key":true,"rotate_key":false}}`, ErrInvalidRequest},
		{"unknown-field", `{"version":1,"method":"up","payload":{"reauth":true,"login":true,"extra":1}}`, ErrInvalidRequest},
		{"reauth-oversized-key", `{"version":1,"method":"up","payload":{"reauth":true,"preauth_key":"` + oversized + `"}}`, ErrFrameTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := DecodeRequest([]byte(tc.body))
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("DecodeRequest(%s) err=%v, want %v", tc.name, err, tc.wantErr)
			}
			if tc.wantErr != nil && req.Payload != nil {
				t.Fatalf("rejected request %s retained payload", tc.name)
			}
		})
	}
}

func TestUpRequestReauthKeyNeverInErrorOrFormatting(t *testing.T) {
	const key = "SYNTHETIC_PREAUTH_KEY_VALUE"
	_, err := DecodeRequest([]byte(`{"version":1,"method":"up","payload":{"reauth":true,"preauth_key":"` + key + `","network":"11111111-1111-4111-8111-111111111111"}}`))
	if err == nil || strings.Contains(err.Error(), key) {
		t.Fatalf("DecodeRequest error leaked key or accepted request: %v", err)
	}
	req := ReauthRequest{PreauthKey: key}
	var logBuf bytes.Buffer
	slog.New(slog.NewTextHandler(&logBuf, nil)).Info("reauth", "req", req)
	for _, out := range []string{req.String(), req.GoString(), fmt.Sprintf("%+v", req), fmt.Sprintf("%#v", req), logBuf.String()} {
		if strings.Contains(out, key) || !strings.Contains(out, diag.Redacted) {
			t.Fatalf("ReauthRequest formatting leaked or omitted redaction: %q", out)
		}
	}
}
