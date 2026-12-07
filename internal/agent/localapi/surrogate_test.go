package localapi

import "testing"

// AB-04/AB-21: check literal JSON escapes, before encoding/json repairs them.
func TestAB04_LocalRequestRejectsSurrogateReplacement(t *testing.T) {
	for _, encoded := range []string{`\ud800`, `\udfff`, `\ufffd`, "\uFFFD"} {
		for name, payload := range map[string]string{
			"target":         `{"target":"` + encoded + `"}`,
			"controller_url": `{"controller_url":"https://` + encoded + `.example"}`,
			"preauth_key":    `{"preauth_key":"` + encoded + `"}`,
		} {
			t.Run(name+"/"+encoded, func(t *testing.T) {
				method := "up"
				if name == "target" {
					method = "ping"
				}
				req, err := DecodeRequest([]byte(`{"version":1,"method":"` + method + `","payload":` + payload + `}`))
				if err != ErrInvalidRequest || req.Version != 0 || req.Method != "" || req.Payload != nil {
					t.Fatalf("replacement request accepted or retained: %v", err)
				}
				if err := ValidateRequest(Request{Version: 1, Method: method, Payload: []byte(payload)}); err != ErrInvalidRequest {
					t.Fatalf("direct payload validation accepted replacement: %v", err)
				}
				if method == "ping" {
					if _, err := DecodePingRequest([]byte(payload)); err != ErrInvalidRequest {
						t.Fatalf("direct ping decoding accepted replacement: %v", err)
					}
				}
			})
		}
	}
}

func TestAB04_LocalRequestPreservesValidSurrogatePair(t *testing.T) {
	p, err := DecodePingRequest([]byte(`{"target":"peer-\ud83d\ude00"}`))
	if err != nil || p.Target != "peer-\U0001F600" {
		t.Fatalf("valid Unicode target was not preserved: %v", err)
	}
	// A literal backslash-u sequence is not a surrogate escape (AB-04).
	p, err = DecodePingRequest([]byte(`{"target":"peer-\\ud800"}`))
	if err != nil || p.Target != `peer-\ud800` {
		t.Fatalf("literal escape text was not preserved: %v", err)
	}
}
