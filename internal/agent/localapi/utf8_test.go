package localapi

import (
	"bytes"
	"errors"
	"testing"
)

// AB-04/AB-21: JSON's replacement of malformed bytes must not turn rejected
// local input into a different accepted request or expose its credential.
func TestAB04_AB21_LocalRequestRejectsInvalidUTF8(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{"ping_target", `{"version":1,"method":"ping","payload":{"target":"\xff"}}`},
		{"controller_url", `{"version":1,"method":"up","payload":{"controller_url":"https://\xff.example"}}`},
		{"preauth_key", `{"version":1,"method":"up","payload":{"preauth_key":"SYNTHETIC_SECRET_\xff"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := bytes.ReplaceAll([]byte(tc.body), []byte(`\xff`), []byte{0xff})
			req, err := DecodeRequest(body)
			if err != ErrInvalidRequest {
				t.Fatalf("malformed UTF-8 error = %v, want fixed invalid-request error", err)
			}
			if req.Version != 0 || req.Method != "" || req.Payload != nil {
				t.Fatal("rejected request retained decoded data")
			}
		})
	}
	if _, err := DecodeRequest(bytes.Repeat([]byte{0xff}, MaxRequestBytes+1)); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("oversized malformed request error = %v", err)
	}
}

func TestAB04_LocalPingUTF8Validation(t *testing.T) {
	for _, bad := range [][]byte{{0xff}, {0x80}, {0xc0, 0xaf}, {0xed, 0xa0, 0x80}, {0xe2, 0x82}} {
		body := append([]byte(`{"target":"`), bad...)
		body = append(body, []byte(`"}`)...)
		if req, err := DecodePingRequest(body); err != ErrInvalidRequest || req != (PingRequest{}) {
			t.Fatalf("malformed UTF-8 ping not rejected with empty result: %v", err)
		}
	}
	for _, target := range []string{"peer", "peer-\u00e9", "peer-\U0001f600"} {
		body := []byte(`{"target":"` + target + `"}`)
		req, err := DecodePingRequest(body)
		if err != nil || req.Target != target {
			t.Fatalf("valid UTF-8 ping changed or rejected: %v", err)
		}
	}
}
