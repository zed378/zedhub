package control

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/preauthkey"
)

// AB-21: configuration diagnostics must not bypass the live object's guards.
func TestAuthenticatorConfigDiagnosticCanaries(t *testing.T) {
	const canary = "synthetic-auth-config-canary"
	key, err := preauthkey.Generate()
	if err != nil {
		t.Fatal("generate synthetic credential")
	}
	machine := MachineAuthenticatorConfig{ControllerID: canary, NetworkID: canary, NodeID: canary}
	enroll := EnrollAuthenticatorConfig{PreAuthKey: key, ControllerID: canary, NetworkID: canary, ClientOpID: []byte(canary)}
	for name, item := range map[string]any{"machine": machine, "machine_pointer": &machine, "enroll": enroll, "enroll_pointer": &enroll} {
		t.Run(name, func(t *testing.T) {
			for _, verb := range []string{"%s", "%v", "%+v", "%#v"} {
				assertNoDiagnosticCanary(t, fmt.Sprintf(verb, item), canary, key.WireValue())
			}
			data, err := json.Marshal(item)
			if err != nil {
				t.Fatal("marshal authenticator config")
			}
			assertNoDiagnosticCanary(t, string(data), canary, key.WireValue(), base64.StdEncoding.EncodeToString([]byte(canary)))
			for _, jsonHandler := range []bool{false, true} {
				var buf bytes.Buffer
				var handler slog.Handler = slog.NewTextHandler(&buf, nil)
				if jsonHandler {
					handler = slog.NewJSONHandler(&buf, nil)
				}
				slog.New(handler).Info("config", "config", item)
				assertNoDiagnosticCanary(t, buf.String(), canary, key.WireValue(), base64.StdEncoding.EncodeToString([]byte(canary)))
			}
		})
	}
}

func TestEnrollmentConfigJSONCanaries(t *testing.T) {
	const canary = "synthetic-enrollment-origin-canary"
	cfg := EnrollmentConfig{ControllerURL: "https://" + canary + ".invalid", ControllerID: canary, ClientOpID: []byte(canary)}
	for _, item := range []any{cfg, &cfg} {
		data, err := json.Marshal(item)
		if err != nil {
			t.Fatal("marshal enrollment config")
		}
		assertNoDiagnosticCanary(t, string(data), canary, base64.StdEncoding.EncodeToString([]byte(canary)))
	}
}

func TestProxyConfigJSONCanaries(t *testing.T) {
	const canary = "synthetic-proxy-origin-canary"
	cfg := ProxyConfig{ProxyURL: "http://" + canary + ".invalid", ProxyHost: canary, ProxyAddr: canary + ":3128"}
	for _, item := range []any{cfg, &cfg} {
		data, err := json.Marshal(item)
		if err != nil {
			t.Fatal("marshal proxy config")
		}
		assertNoDiagnosticCanary(t, string(data), canary)
	}
}

func assertNoDiagnosticCanary(t *testing.T, output string, canaries ...string) {
	t.Helper()
	for _, canary := range canaries {
		if strings.Contains(output, canary) {
			t.Error("diagnostic output exposed synthetic sensitive material")
		}
	}
}
