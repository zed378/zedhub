package identity

import (
	"strings"
	"testing"
)

func TestAB01_ControllerAddressStrictRoundTrip(t *testing.T) {
	for _, pending := range []bool{false, true} {
		base := validJSON
		if pending {
			base = pendingJSON
		}
		raw := strings.TrimSuffix(base, "}") + `,"controller_url":"https://controller.example:443"}`
		r, err := parseBinding([]byte(raw), pending)
		if err != nil {
			t.Fatal("bound address rejected")
		}
		encoded, err := Encode(*r)
		if pending {
			p, e := ParsePending([]byte(raw))
			if e != nil {
				t.Fatal(e)
			}
			encoded, err = EncodePending(*p)
		}
		if err != nil || !strings.Contains(string(encoded), `"controller_url":"https://controller.example:443"`) {
			t.Fatal("address lost")
		}
		for _, value := range []string{`null`, `""`, `"http://controller.example"`, `"https://user:canary@controller.example"`, `"https://controller.example/path"`} {
			bad := strings.Replace(raw, `"https://controller.example:443"`, value, 1)
			if _, err := parseBinding([]byte(bad), pending); err == nil {
				t.Fatal("invalid bound address accepted")
			}
		}
		if _, err := parseBinding([]byte(strings.TrimSuffix(raw, "}")+`,"controller_url":"https://other.example:443"}`), pending); err == nil {
			t.Fatal("duplicate address accepted")
		}
	}
}
