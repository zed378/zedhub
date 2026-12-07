package diag

import (
	"strings"
	"testing"
)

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
			err := ScanForSecretPatterns(strings.NewReader(input))
			if err == nil {
				t.Fatal("truncated private key bypassed secret scanner")
			}
			if strings.Contains(err.Error(), "fixture-truncated-key-body") {
				t.Fatal("scanner error exposed truncated private key body")
			}
			if err := ScanForSecretPatterns(strings.NewReader(Redact(input))); err != nil {
				t.Fatal("redacted truncated private key rejected")
			}
		})
	}
}
