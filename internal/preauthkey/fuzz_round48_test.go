package preauthkey

import (
	"bytes"
	"encoding/base64"
	"testing"
)

// ADR-072/AB-01: exercise the valid credential space directly; arbitrary wire
// mutations in FuzzParse mostly exercise rejection rather than round-tripping.
func FuzzGeneratedKeyRoundTrip(f *testing.F) {
	f.Add(make([]byte, keySize))
	f.Add(bytes.Repeat([]byte{0xff}, keySize))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) != keySize {
			return
		}
		key, err := generate(bytes.NewReader(data))
		if err != nil {
			t.Fatal("generation from complete entropy failed")
		}
		wire := key.WireValue()
		if wire != prefix+base64.RawURLEncoding.EncodeToString(data) {
			t.Fatal("wire encoding changed entropy")
		}
		parsed, err := Parse(wire)
		if err != nil || parsed.WireValue() != wire {
			t.Fatal("generated credential did not round-trip")
		}
		if _, err := Parse(wire + "="); err == nil {
			t.Fatal("padding normalized into an accepted credential")
		}
		if _, err := Parse(wire + "\n"); err == nil {
			t.Fatal("newline normalized into an accepted credential")
		}
	})
}
