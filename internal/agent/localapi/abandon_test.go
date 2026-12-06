package localapi

import "testing"

func TestAB04_AbandonPayloadStrictBoolean(t *testing.T) {
	for _, tc := range []struct {
		payload string
		valid   bool
	}{
		{`{"abandon_pending":true}`, true},
		{`{"abandon_pending":false}`, true},
		{`{}`, true},
		{`{"abandon_pending":"true"}`, false},
		{`{"abandon_pending":1}`, false},
		{`{"abandon_pending":true,"abandon_pending":false}`, false},
		{`{"abandonPending":true}`, false},
	} {
		_, err := DecodeRequest([]byte(`{"version":1,"method":"up","payload":` + tc.payload + `}`))
		if (err == nil) != tc.valid {
			t.Errorf("payload=%s accepted=%v want=%v", tc.payload, err == nil, tc.valid)
		}
	}
}
