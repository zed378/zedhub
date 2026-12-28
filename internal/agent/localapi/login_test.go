package localapi

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/diag"
)

func TestUpRequestLoginValidation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		body  string
		valid bool
	}{
		{"login-only", `{"version":1,"method":"up","payload":{"login":true}}`, true},
		{"login-new-code", `{"version":1,"method":"up","payload":{"login":true,"new_code":true}}`, true},
		{"login-with-network", `{"version":1,"method":"up","payload":{"login":true,"network":"11111111-1111-4111-8111-111111111111"}}`, true},
		{"new-code-without-login", `{"version":1,"method":"up","payload":{"new_code":true}}`, false},
		{"login-with-preauth-key", `{"version":1,"method":"up","payload":{"login":true,"preauth_key":"synthetic"}}`, false},
		{"login-with-abandon", `{"version":1,"method":"up","payload":{"login":true,"abandon_pending":true}}`, false},
		{"login-string-type", `{"version":1,"method":"up","payload":{"login":"true"}}`, false},
		{"duplicate-login", `{"version":1,"method":"up","payload":{"login":true,"login":false}}`, false},
		{"unknown-field", `{"version":1,"method":"up","payload":{"login":true,"extra":1}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DecodeRequest([]byte(tc.body))
			if (err == nil) != tc.valid {
				t.Fatalf("DecodeRequest(%s) err=%v, want valid=%t", tc.body, err, tc.valid)
			}
		})
	}
}

func TestUpPendingRedaction(t *testing.T) {
	const code = "ABCD-EFGH"
	p := UpPending{
		Reason:             "login",
		UserCode:           code,
		LoginOrigin:        "https://controller.example",
		MachineFingerprint: "0123-4567-89ab-cdef-0123-4567-89ab-cdef",
		ExpiresAtUnix:      1800000000,
	}
	var logBuf bytes.Buffer
	slog.New(slog.NewTextHandler(&logBuf, nil)).Info("pending", "p", p)
	for _, out := range []string{p.String(), p.GoString(), fmt.Sprintf("%+v", p), fmt.Sprintf("%#v", p), logBuf.String()} {
		if strings.Contains(out, code) || !strings.Contains(out, diag.Redacted) {
			t.Fatalf("UpPending formatting leaked or omitted redaction: %q", out)
		}
	}
}
