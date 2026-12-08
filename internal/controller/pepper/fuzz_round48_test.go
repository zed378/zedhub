package pepper

import (
	"bytes"
	"fmt"
	"testing"
)

// ADR-076/AB-21: wrapping and retrieving a pepper must copy its bytes, so
// mutations by either caller cannot change the retained secret.
func FuzzSecretCopy(f *testing.F) {
	f.Add(make([]byte, Size))
	f.Add(bytes.Repeat([]byte{0xff}, Size))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) != Size {
			return
		}
		var original [Size]byte
		copy(original[:], data)
		source := original
		secret := FromBytes(source)
		source[0] ^= 0xff
		got, ok := secret.Bytes()
		if !ok || got != original {
			t.Fatal("pepper did not round-trip independently of source")
		}
		got[0] ^= 0xff
		again, ok := secret.Bytes()
		if !ok || again != original {
			t.Fatal("returned bytes alias retained secret")
		}
		if fmt.Sprintf("%v", secret) != "[REDACTED]" || secret.LogValue().String() != "[REDACTED]" {
			t.Fatal("pepper diagnostics did not redact")
		}
	})
}
