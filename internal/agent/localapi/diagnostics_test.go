package localapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// AB-21: both decoded credentials and raw local frames are diagnostic hazards.
func TestAB21RequestDiagnostics(t *testing.T) {
	key := "zhpa_" + strings.Repeat("A", 43)
	up := UpRequest{ControllerURL: "https://synthetic-route.invalid", PreauthKey: key}
	data, err := json.Marshal(up)
	if err != nil {
		t.Fatal("encode synthetic request")
	}
	req := Request{Version: 1, Method: "up", Payload: data}
	for _, value := range []any{up, &up, req, &req, struct{ Request Request }{req}, struct{ Up UpRequest }{up}} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
			output := fmt.Sprintf(format, value)
			if !strings.Contains(output, "[REDACTED]") || strings.Contains(output, key) || strings.Contains(output, "synthetic-route") {
				t.Errorf("credential-bearing request was not redacted for format %s", format)
			}
		}
	}
	// AB-21: use structured groups rather than serializing a transport wrapper.
	for _, value := range []any{up, &up, req, &req} {
		for _, jsonLog := range []bool{false, true} {
			var output bytes.Buffer
			var handler slog.Handler = slog.NewTextHandler(&output, nil)
			if jsonLog {
				handler = slog.NewJSONHandler(&output, nil)
			}
			slog.New(handler).Info("request", "request", value, "group", slog.GroupValue(slog.Any("request", value)))
			if strings.Contains(output.String(), key) || strings.Contains(output.String(), "synthetic-route") {
				t.Error("structured diagnostic exposed request data")
			}
		}
	}
	encoded, err := json.Marshal(req)
	if err != nil {
		t.Fatal("encode synthetic envelope")
	}
	decoded, err := DecodeRequest(encoded)
	var wire UpRequest
	if err != nil || json.Unmarshal(decoded.Payload, &wire) != nil || wire.PreauthKey != key || up.PreauthKey != key {
		t.Fatal("diagnostic redaction changed credential transport")
	}
}
