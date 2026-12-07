package cli

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// AB-21: diagnostics must not expose the transient credential or controller route.
func TestAB21UpPayloadDiagnostics(t *testing.T) {
	key := "zhpa_" + strings.Repeat("A", 43)
	payload := UpPayload{ControllerURL: "https://synthetic-route.invalid", PreauthKey: []byte(key)}
	for _, value := range []any{payload, &payload, struct{ Payload UpPayload }{payload}} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
			output := fmt.Sprintf(format, value)
			if !strings.Contains(output, "[REDACTED]") || strings.Contains(output, key) || strings.Contains(output, hex.EncodeToString([]byte(key))) || strings.Contains(output, "synthetic-route") {
				t.Errorf("credential-bearing payload was not redacted for format %s", format)
			}
		}
	}
	// AB-21: structured groups resolve LogValue; arbitrary JSON encoding remains
	// the explicit credential transport and must never be used as a log sink.
	for _, value := range []any{payload, &payload} {
		for _, jsonLog := range []bool{false, true} {
			var output bytes.Buffer
			var handler slog.Handler = slog.NewTextHandler(&output, nil)
			if jsonLog {
				handler = slog.NewJSONHandler(&output, nil)
			}
			slog.New(handler).Info("request", "payload", value, "group", slog.GroupValue(slog.Any("payload", value)))
			if strings.Contains(output.String(), key) || strings.Contains(output.String(), "synthetic-route") {
				t.Error("structured diagnostic exposed payload data")
			}
		}
	}
	encoded, err := json.Marshal(&payload)
	var wire struct {
		Key string `json:"preauth_key"`
	}
	if err != nil || json.Unmarshal(encoded, &wire) != nil || wire.Key != key {
		t.Fatal("diagnostic redaction changed credential transport")
	}
	if string(payload.PreauthKey) != key {
		t.Fatal("diagnostics mutated credential")
	}
}
