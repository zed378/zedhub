package abuse

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/localapi"
)

// AB-21/P1-11: checking only the in-memory error misses disclosure introduced
// during encoding or framing. These synthetic markers must never reach a client.
func TestAB21_Phase1LocalErrorWireExcludesCanaries(t *testing.T) {
	for _, code := range []string{"INVALID_ARGUMENT", "UNIMPLEMENTED", "INTERNAL"} {
		t.Run(code, func(t *testing.T) {
			for _, message := range []string{
				"SYNTHETIC_SECRET_wire",
				"prefix private key synthetic suffix",
				"prefix preauth synthetic suffix",
				"prefix token synthetic suffix",
				strings.Repeat("x", 513),
			} {
				encoded, err := localapi.EncodeResponse(localapi.ErrorResponse(code, message))
				if err != nil {
					t.Fatal("error response encoding failed")
				}
				if bytes.Contains(encoded, []byte(message)) {
					t.Fatal("encoded error disclosed synthetic input")
				}
				var wire bytes.Buffer
				if err := localapi.WriteFrame(&wire, encoded, localapi.MaxResponseBytes); err != nil {
					t.Fatal("error response framing failed")
				}
				body, err := localapi.ReadFrame(&wire, localapi.MaxResponseBytes)
				if err != nil {
					t.Fatal("error response frame could not be read")
				}
				var decoded localapi.Response
				if err := json.Unmarshal(body, &decoded); err != nil {
					t.Fatal("error response JSON could not be read")
				}
				if decoded.Version != localapi.ProtocolVersion || decoded.OK || len(decoded.Payload) != 0 || decoded.Error == nil {
					t.Fatal("error response carried unexpected authority or payload")
				}
				if decoded.Error.Code != code || decoded.Error.Message != "local operation failed" {
					t.Fatal("error response did not retain the fixed safe outcome")
				}
				var fields map[string]json.RawMessage
				if err := json.Unmarshal(body, &fields); err != nil || len(fields) != 3 {
					t.Fatal("error response exposed additional fields")
				}
			}
		})
	}
}
