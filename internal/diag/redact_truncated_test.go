package diag

import (
	"context"
	"strings"
	"testing"
)

// AB-21: collection can stop inside a quoted credential, including after an escape.
func TestAB21RedactTruncatedQuotedCredential(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input string
	}{
		{"double quote", `password="fixture prefix tail`},
		{"single quote", `password='fixture prefix tail`},
		{"json", `{"api_token":"fixture, prefix; tail`},
		{"escaped quote", `password="fixture\" prefix tail`},
		{"trailing escape", `password="fixture prefix tail\`},
		{"newline", "password=\"fixture\nprefix tail"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Redact(tc.input)
			if strings.Contains(got, "fixture") || strings.Contains(got, "prefix") || strings.Contains(got, "tail") {
				t.Fatal("truncated quoted credential reached diagnostic output")
			}
			if !strings.Contains(got, Redacted) {
				t.Fatal("truncated quoted credential was not marked as redacted")
			}
			if err := ScanForSecretPatterns(context.Background(), strings.NewReader(got)); err != nil {
				t.Fatal("redacted truncated credential rejected")
			}
		})
	}
}

// AB-21: a whitespace boundary after the marker must not hide a truncated secret.
func TestAB21ScannerRejectsTruncatedQuotedRedactedPrefix(t *testing.T) {
	for _, input := range []string{
		`password="[REDACTED] fixture tail`,
		`password='[REDACTED] fixture tail`,
	} {
		if err := ScanForSecretPatterns(context.Background(), strings.NewReader(input)); err == nil {
			t.Fatal("truncated quoted credential with redacted prefix bypassed scanner")
		} else if strings.Contains(err.Error(), "fixture") || strings.Contains(err.Error(), "tail") {
			t.Fatal("scanner error exposed truncated credential bytes")
		}
	}
}

// AB-21: a missing closing quote must not erase a one-byte credential suffix.
func TestAB21ScannerRejectsTruncatedQuotedRedactedSingleByteSuffix(t *testing.T) {
	for _, quote := range []string{`"`, `'`} {
		for _, suffix := range []string{"x", `\`, "\n"} {
			input := "password=" + quote + Redacted + suffix
			if err := ScanForSecretPatterns(context.Background(), strings.NewReader(input)); err == nil {
				t.Fatal("truncated quoted credential suffix bypassed scanner")
			}
			if err := ScanForSecretPatterns(context.Background(), strings.NewReader(Redact(input))); err != nil {
				t.Fatal("redacted truncated credential rejected")
			}
		}
	}
}

// AB-21: truncated error or panic output must not expose a partial PEM key.
func TestAB21RedactTruncatedPrivateKey(t *testing.T) {
	for _, kind := range []string{"", "RSA ", "EC ", "OPENSSH "} {
		t.Run(kind, func(t *testing.T) {
			input := "failure\n-----BEGIN " + kind + "PRIVATE KEY-----\nfixture-truncated-key-body\nmore-fixture-key-bytes"
			got := Redact(input)
			if strings.Contains(got, "fixture-truncated-key-body") || strings.Contains(got, "more-fixture-key-bytes") {
				t.Fatal("truncated private key body reached diagnostic output")
			}
			if got != "failure\n[REDACTED]" {
				t.Fatal("truncated private key was not redacted through end of diagnostic")
			}
		})
	}
}

// AB-21: a scanner must detect a key even when diagnostic collection stops early.
func TestAB21ScannerRejectsTruncatedPrivateKey(t *testing.T) {
	for _, kind := range []string{"", "RSA ", "EC ", "OPENSSH "} {
		t.Run(kind, func(t *testing.T) {
			input := "-----BEGIN " + kind + "PRIVATE KEY-----\nfixture-truncated-key-body"
			err := ScanForSecretPatterns(context.Background(), strings.NewReader(input))
			if err == nil {
				t.Fatal("truncated private key bypassed secret scanner")
			}
			if strings.Contains(err.Error(), "fixture-truncated-key-body") {
				t.Fatal("scanner error exposed truncated private key body")
			}
			if err := ScanForSecretPatterns(context.Background(), strings.NewReader(Redact(input))); err != nil {
				t.Fatal("redacted truncated private key rejected")
			}
		})
	}
}
