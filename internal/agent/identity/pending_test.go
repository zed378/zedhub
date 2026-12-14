package identity

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"
)

const pendingJSON = `{"version":1,"controller_id":"controller-test","network_id":"11111111-1111-4111-8111-111111111111","client_op_id":"AP+A"}`

func TestAB01_PendingStrictJSON(t *testing.T) {
	p, err := ParsePending([]byte(pendingJSON))
	if err != nil || !bytes.Equal(p.ClientOpID, []byte{0, 255, 128}) {
		t.Fatal("pending retry bytes lost")
	}
	data, err := EncodePending(*p)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParsePending(data)
	if err != nil || !reflect.DeepEqual(p, back) {
		t.Fatal("pending round trip changed")
	}
	if _, err := ParsePending(append([]byte(pendingJSON), bytes.Repeat([]byte(" "), MaxBytes-len(pendingJSON))...)); err != nil {
		t.Fatal("size boundary refused")
	}
	for i, raw := range []string{
		"", `null`, `{}`, pendingJSON + `{}`, strings.Repeat(" ", MaxBytes+1),
		strings.Replace(pendingJSON, `"version":1`, `"version":2`, 1),
		strings.Replace(pendingJSON, `"version":1`, `"version":1,"version":1`, 1),
		strings.Replace(pendingJSON, `"version":1`, `"version":1,"\u0076ersion":1`, 1),
		strings.Replace(pendingJSON, `"version":1`, `"Version":1`, 1),
		strings.Replace(pendingJSON, `"version":1`, `"version":null`, 1),
		strings.Replace(pendingJSON, `"version":1`, `"version":1,"preauth_key":"synthetic-canary"`, 1),
		strings.Replace(pendingJSON, `"version":1`, `"version":1,"node_id":"22222222-2222-4222-8222-222222222222"`, 1),
		strings.Replace(pendingJSON, `"AP+A"`, `null`, 1),
		strings.Replace(pendingJSON, `"AP+A"`, `[0,255,128]`, 1),
		strings.Replace(pendingJSON, `"AP+A"`, `"AP/="`, 1),
		strings.Replace(pendingJSON, `"AP+A"`, `"AP+\nA"`, 1),
		strings.Replace(pendingJSON, `"AP+A"`, `""`, 1),
		strings.Replace(pendingJSON, `controller-test`, `bad\ncontroller`, 1),
		strings.Replace(pendingJSON, `controller-test`, `bad\ud800controller`, 1),
		strings.Replace(pendingJSON, `11111111-1111-4111-8111-111111111111`, `bad-network`, 1),
	} {
		if _, err := ParsePending([]byte(raw)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("case %d accepted", i)
		}
	}
	for _, n := range []int{1, 128} {
		p.ClientOpID = bytes.Repeat([]byte{255}, n)
		data, err := EncodePending(*p)
		if err != nil {
			t.Fatal(err)
		}
		back, err := ParsePending(data)
		if err != nil || !bytes.Equal(back.ClientOpID, p.ClientOpID) {
			t.Fatal("opaque operation changed")
		}
	}
	p.ClientOpID = make([]byte, 129)
	if _, err := EncodePending(*p); !errors.Is(err, ErrInvalid) {
		t.Fatal("oversized operation accepted")
	}
	if _, err := ParsePending([]byte{0xff}); !errors.Is(err, ErrInvalid) {
		t.Fatal("invalid UTF-8 accepted")
	}
}

func FuzzParsePending(f *testing.F) {
	f.Add([]byte(pendingJSON))
	f.Add([]byte(strings.TrimSuffix(pendingJSON, "}") + `,"controller_url":"https://controller.example:443"}`))
	f.Add([]byte(`{"version":1,"version":1}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := ParsePending(data)
		if err != nil {
			return
		}
		encoded, err := EncodePending(*p)
		if err != nil || len(encoded) > MaxBytes {
			t.Fatal("accepted pending cannot encode")
		}
		back, err := ParsePending(encoded)
		if err != nil || !reflect.DeepEqual(p, back) {
			t.Fatal("pending round trip changed")
		}
	})
}
