package localapi

import (
	"encoding/json"
	"testing"
)

func TestAB04_ExitRequest(t *testing.T) {
	for payload, want := range map[string]bool{
		`{"action":"list"}`:                true,
		`{"action":"clear"}`:               true,
		`{"action":"set","node":"berlin"}`: true,
		`{"action":"set","node":"berlin","allow_lan":true,"dns":["192.0.2.53"]}`: true,
		``:                                    false,
		`{}`:                                  false,
		`{"action":"up"}`:                     false,
		`{"action":"set"}`:                    false,
		`{"action":"list","node":"berlin"}`:   false,
		`{"action":"clear","allow_lan":true}`: false,
		`{"action":"set","node":"a","x":1}`:   false,
		`{"action":"set","node":"a","dns":["name"]}`:                                          false,
		`{"action":"set","node":"a","dns":["fe80::1%eth0"]}`:                                  false,
		`{"action":"set","node":"a","dns":["::ffff:192.0.2.1"]}`:                              false,
		`{"action":"set","node":"a","dns":["192.0.2.1","192.0.2.1"]}`:                         false,
		`{"action":"set","node":"a","dns":["192.0.2.1","192.0.2.2","192.0.2.3","192.0.2.4"]}`: false,
	} {
		err := ValidateRequest(Request{Version: ProtocolVersion, Method: "exit", Payload: json.RawMessage(payload)})
		if (err == nil) != want {
			t.Errorf("%s: %v", payload, err)
		}
	}
}
