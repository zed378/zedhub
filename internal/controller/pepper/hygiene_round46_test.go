package pepper

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// AB-21: fmt skips methods on unexported containing fields, so checking only
// the ASCII canary would miss a disclosure as decimal or hexadecimal bytes.
func TestAB21_R46PepperNestedFormattingAndJSONLogCanaries(t *testing.T) {
	var raw [Size]byte
	copy(raw[:], "R46_SYNTHETIC_PEPPER_CANARY_000000")
	secret := FromBytes(raw)
	holder := struct{ secret Secret }{secret: secret}
	var output bytes.Buffer
	slog.New(slog.NewJSONHandler(&output, nil)).Info("pepper", "secret", secret)
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%X", "%d", "%q"} {
		_, _ = fmt.Fprintf(&output, verb, holder)
		_, _ = fmt.Fprintf(&output, verb, &holder)
	}
	for _, representation := range []string{
		string(raw[:]), hex.EncodeToString(raw[:]), strings.ToUpper(hex.EncodeToString(raw[:])),
		"82 52 54 95 83 89", "0x52, 0x34, 0x36, 0x5f",
	} {
		if strings.Contains(output.String(), representation) {
			t.Fatal("pepper canary reached formatted output")
		}
	}
}
