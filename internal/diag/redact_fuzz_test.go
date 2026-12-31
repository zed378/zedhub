package diag

import (
	"context"
	"strings"
	"testing"
)

// FuzzRedact exercises the diagnostic parser with bounded inputs. Redaction is
// deliberately idempotent so a diagnostic can pass through multiple error
// boundaries without changing its safe representation (AB-21).
func FuzzRedact(f *testing.F) {
	for _, seed := range []string{
		"operation failed: password=" + "fx-secret",
		"Authorization: Bearer synthetic-token",
		"Proxy-Authorization: Basic Zml4dHVyZTpmaXh0dXJl",
		"-----BEGIN " + "PRIVATE KEY-----\nsynthetic-key",
		"plain diagnostic",
		"password=\"unterminated synthetic value",
		`pAsswd=""0`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, diagnostic string) {
		if len(diagnostic) > 4096 {
			t.Skip("diagnostic exceeds the bounded fuzz input budget")
		}
		got := Redact(diagnostic)
		if len(got) > maxDiagnosticBytes {
			t.Fatalf("redaction exceeded size limit: %d", len(got))
		}
		if again := Redact(got); again != got {
			t.Fatalf("redaction is not idempotent: first %q, second %q", got, again)
		}
		if err := ScanForSecretPatterns(context.Background(), strings.NewReader(got)); err != nil {
			t.Fatalf("redacted output still matches secret scanner: %v", err)
		}
	})
}

// AB-21: the bounded scanner must reach the same decision regardless of how a
// reader fragments diagnostic bytes, including inside UTF-8 and secret markers.
func FuzzScanForSecretPatterns(f *testing.F) {
	for _, seed := range []string{
		"", "plain diagnostic", "password=" + "fx-value",
		"token=[REDACTED]", "token=[REDACTED]synthetic-tail",
		`password="[REDACTED]x`, `password='[REDACTED]x`,
		"-----BEGIN " + "PRIVATE KEY-----\nsynthetic-body",
		"SYNTHETIC_SECRET_fixture", "\xff\x00password=" + "fx-value",
		"proxy authentication failed: Basic Zml4dHVyZTpmaXh0dXJl",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, diagnostic string) {
		if len(diagnostic) > 4096 {
			t.Skip("diagnostic exceeds the bounded fuzz input budget")
		}
		whole := ScanForSecretPatterns(context.Background(), strings.NewReader(diagnostic))
		fragmented := ScanForSecretPatterns(context.Background(), diagnosticFragmentReader{strings.NewReader(diagnostic)})
		if (whole == nil) != (fragmented == nil) {
			t.Fatal("scanner decision depends on read fragmentation")
		}
		if whole != nil && whole.Error() != fragmented.Error() {
			t.Fatal("scanner error depends on read fragmentation")
		}
	})
}

type diagnosticFragmentReader struct {
	*strings.Reader
}

func (r diagnosticFragmentReader) Read(p []byte) (int, error) {
	if len(p) > 1 {
		p = p[:1]
	}
	return r.Reader.Read(p)
}
