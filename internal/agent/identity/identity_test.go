package identity

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

const validJSON = `{"version":1,"controller_id":"controller-test","network_id":"11111111-1111-4111-8111-111111111111","node_id":"22222222-2222-4222-8222-222222222222","client_op_id":"AP+A"}`

func TestIdentityPreservesUnicodeControllerID(t *testing.T) {
	for encoded, want := range map[string]string{
		`\ud83d\ude00`: "\U0001f600",
		`\\ud800`:      `\ud800`,
		`\ufffd`:       "\ufffd",
		"\ufffd":       "\ufffd",
	} {
		r, err := Parse([]byte(strings.Replace(validJSON, "controller-test", encoded, 1)))
		if err != nil || r.ControllerID != want {
			t.Fatalf("controller ID %q did not round trip: %v", encoded, err)
		}
	}
}

func TestAB04_IdentityStrictJSON(t *testing.T) {
	r, err := Parse([]byte(validJSON))
	if err != nil || r == nil || !bytes.Equal(r.ClientOpID, []byte{0, 255, 128}) {
		t.Fatal("valid identity did not preserve opaque retry bytes")
	}
	if _, err := Parse(append([]byte(validJSON), bytes.Repeat([]byte(" "), 4096-len(validJSON))...)); err != nil {
		t.Fatal("identity at size boundary rejected")
	}
	for index, raw := range []string{
		`null`, `{}`, validJSON + `{}`, strings.Repeat(" ", 4097),
		strings.Replace(validJSON, `"version":1`, `"version":2`, 1),
		strings.Replace(validJSON, `"version":1`, `"version":1,"version":1`, 1),
		strings.Replace(validJSON, `"version":1`, `"version":1,"\u0076ersion":1`, 1),
		strings.Replace(validJSON, `"version":1`, `"Version":1`, 1),
		strings.Replace(validJSON, `"version":1`, `"version":null`, 1),
		strings.Replace(validJSON, `"version":1`, `"extra":1,"version":1`, 1),
		strings.Replace(validJSON, `"AP+A"`, `null`, 1),
		strings.Replace(validJSON, `"AP+A"`, `""`, 1),
		strings.Replace(validJSON, `"AP+A"`, `[0,255,128]`, 1),
		strings.Replace(validJSON, `"AP+A"`, `"AP/="`, 1),
		strings.Replace(validJSON, `"AP+A"`, `"AP+\\nA"`, 1),
		strings.Replace(validJSON, `controller-test`, `bad\ncontroller`, 1),
		strings.Replace(validJSON, `controller-test`, `bad\ud800controller`, 1),
		strings.Replace(validJSON, `controller-test`, `bad\udfffcontroller`, 1),
		strings.Replace(validJSON, `11111111-1111-4111-8111-111111111111`, `not-a-uuid`, 1),
	} {
		if _, err := Parse([]byte(raw)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid identity case %d accepted or unsanitized error", index)
		}
	}
	for _, n := range []int{1, 128} {
		r.ClientOpID = bytes.Repeat([]byte{255}, n)
		encoded, err := Encode(*r)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := Parse(encoded)
		if err != nil || !reflect.DeepEqual(r, decoded) {
			t.Fatal("retry bytes changed")
		}
	}
	r.ClientOpID = make([]byte, 129)
	if _, err := Encode(*r); !errors.Is(err, ErrInvalid) {
		t.Fatal("oversized retry ID accepted")
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(validJSON))
	f.Add([]byte(strings.TrimSuffix(validJSON, "}") + `,"controller_url":"https://controller.example:443"}`))
	f.Add([]byte(`{"version":1,"version":1}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := Parse(data)
		if err != nil {
			return
		}
		encoded, err := Encode(*r)
		if err != nil || len(encoded) > MaxBytes || !json.Valid(encoded) {
			t.Fatal("accepted identity cannot be encoded")
		}
		back, err := Parse(encoded)
		if err != nil || !reflect.DeepEqual(r, back) {
			t.Fatal("identity round trip changed")
		}
	})
}
