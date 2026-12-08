package localapi

import (
	"errors"
	"testing"
)

// AB-04: aliases must not override an already supplied command or payload field.
func TestAB04_RejectFoldedDuplicateRequestFields(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{"method", `{"version":1,"method":"status","METHOD":"down","payload":{}}`},
		{"method_reverse", `{"version":1,"METHOD":"down","method":"status","payload":{}}`},
		{"version", `{"version":2,"VERSION":1,"method":"status","payload":{}}`},
		{"payload", `{"version":1,"method":"ping","payload":{"target":"first"},"PAYLOAD":{"target":"second"}}`},
		{"target", `{"version":1,"method":"ping","payload":{"target":"first","TARGET":"second"}}`},
		{"abandon_pending", `{"version":1,"method":"up","payload":{"abandon_pending":false,"ABANDON_PENDING":true}}`},
		{"long_s", `{"version":2,"ver\u017fion":1,"method":"status","payload":{}}`},
		{"kelvin", `{"version":1,"method":"up","payload":{"preauth_key":"first","preauth_\u212aey":"second"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := DecodeRequest([]byte(tc.body))
			if !errors.Is(err, ErrInvalidRequest) {
				t.Fatal("ambiguous request did not fail closed")
			}
			if req.Version != 0 || req.Method != "" || req.Payload != nil {
				t.Fatal("rejected request retained dispatchable data")
			}
		})
	}
}

// AB-04: direct payload consumers must enforce the same ambiguity rejection.
func TestAB04_RejectFoldedDuplicatePingFields(t *testing.T) {
	if _, err := DecodePingRequest([]byte(`{"target":"first","TARGET":"second"}`)); !errors.Is(err, ErrInvalidRequest) {
		t.Fatal("ambiguous ping payload did not fail closed")
	}
	got, err := DecodePingRequest([]byte(`{"target":"TARGET","family":"ipv6","count":2}`))
	if err != nil || got.Target != "TARGET" || got.Family != "ipv6" || got.Count != 2 {
		t.Fatal("unambiguous payload or case-sensitive target value changed")
	}
}
