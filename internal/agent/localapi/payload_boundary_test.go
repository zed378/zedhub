package localapi

import (
	"encoding/json"
	"errors"
	"testing"
)

// P1-11 section 09 requires an object payload; JSON null must not become an
// empty command and reach privileged lifecycle handlers (AB-04, AB-20).
func TestAB04_LocalPayloadObjectBoundary(t *testing.T) {
	for _, method := range []string{"up", "down", "status", "ping"} {
		for _, raw := range []string{"null", " \r\n null\t ", "[]", "false", "0", `""`} {
			t.Run(method+"/"+raw, func(t *testing.T) {
				req := Request{Version: ProtocolVersion, Method: method, Payload: json.RawMessage(raw)}
				if err := ValidateRequest(req); !errors.Is(err, ErrInvalidRequest) {
					t.Fatalf("non-object payload accepted: %v", err)
				}
				data := []byte(`{"version":1,"method":"` + method + `","payload":` + raw + `}`)
				got, err := DecodeRequest(data)
				if !errors.Is(err, ErrInvalidRequest) || got.Payload != nil || got.Method != "" {
					t.Fatal("non-object envelope payload accepted or retained")
				}
			})
		}
	}
	for _, method := range []string{"up", "down", "status"} {
		for _, raw := range []string{"", "{}", " \r\n {}\t "} {
			t.Run(method+"/valid/"+raw, func(t *testing.T) {
				if err := ValidateRequest(Request{Version: ProtocolVersion, Method: method, Payload: json.RawMessage(raw)}); err != nil {
					t.Fatalf("empty object or omitted payload rejected: %v", err)
				}
			})
		}
	}
}
