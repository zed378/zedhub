package diag

import (
	"strings"
	"testing"
)

func TestRedactCredentialDiagnostics(t *testing.T) {
	const synthetic = "SYNTHETIC_SECRET_7f1d9a"
	input := "request failed: Authorization: Bearer " + synthetic + ", password=" + synthetic
	got := Redact(input)

	if strings.Contains(got, synthetic) {
		t.Fatal("redacted diagnostic contains synthetic secret")
	}
	if !strings.Contains(got, Redacted) {
		t.Fatal("redacted diagnostic does not mark removed values")
	}
}

func TestRedactKeyAssignments(t *testing.T) {
	for _, field := range []string{"private_key", "node-key", "machine_key", "disco-key", "session_cookie", "totp_secret", "api_token"} {
		t.Run(field, func(t *testing.T) {
			input := field + "=SYNTHETIC_KEY_VALUE"
			if err := ScanForSecretPatterns(strings.NewReader(input)); err == nil {
				t.Fatal("credential assignment was not detected")
			}
			got := Redact(input)
			if strings.Contains(got, "SYNTHETIC_KEY_VALUE") {
				t.Fatal("redacted diagnostic contains synthetic credential value")
			}
			if !strings.Contains(got, Redacted) {
				t.Fatal("redacted diagnostic does not mark removed credential value")
			}
		})
	}
}

func TestScanForSecretPatternsFailsWithoutPrintingValue(t *testing.T) {
	const synthetic = "SYNTHETIC_SECRET_7f1d9a"
	for _, outputKind := range []string{"log", "error", "metric", "test report"} {
		t.Run(outputKind, func(t *testing.T) {
			err := ScanForSecretPatterns(strings.NewReader(outputKind + " leaked " + synthetic))
			if err == nil {
				t.Fatal("expected synthetic secret violation to fail the check")
			}
			if strings.Contains(err.Error(), synthetic) {
				t.Fatal("scanner error printed matched value")
			}
		})
	}
}

func TestScanForSecretPatternsAcceptsSafeOutput(t *testing.T) {
	if err := ScanForSecretPatterns(strings.NewReader("node-synthetic-0001 operation failed")); err != nil {
		t.Fatal("safe synthetic diagnostic was rejected")
	}
}

func TestScanForSecretPatternsAcceptsRedactedOutput(t *testing.T) {
	value := "SYNTHETIC_KEY_VALUE"
	input := "token=" + value + " password='" + value + "' Authorization: Bearer " + value
	if err := ScanForSecretPatterns(strings.NewReader(Redact(input))); err != nil {
		t.Fatalf("redacted diagnostic was rejected: %v", err)
	}
	if err := ScanForSecretPatterns(strings.NewReader("token=REDACTED")); err == nil {
		t.Fatal("value without the exact marker was accepted")
	}
}

func TestAB21RedactAuthorizationBearer(t *testing.T) {
	const value = "fixture-bearer-credential"
	for _, field := range []string{"Authorization: Bearer ", "authorization=Bearer "} {
		t.Run(field, func(t *testing.T) {
			got := Redact(field + value)
			if strings.Contains(got, value) {
				t.Fatal("authorization diagnostic retained the bearer credential")
			}
			if err := ScanForSecretPatterns(strings.NewReader(got)); err != nil {
				t.Fatalf("redacted authorization rejected: %v", err)
			}
		})
	}
}

func TestAB21RedactQuotedCredentialAssignments(t *testing.T) {
	for _, input := range []string{
		`{"password":"fx-tail"}`,
		`{"api_token": "fx-tail"}`,
		`password="fx\"-tail"`,
		`password='fx\'-tail'`,
	} {
		t.Run(input, func(t *testing.T) {
			if err := ScanForSecretPatterns(strings.NewReader(input)); err == nil {
				t.Fatal("quoted credential assignment was not detected")
			}
			got := Redact(input)
			if strings.Contains(got, "fixture-") {
				t.Fatal("quoted diagnostic retained credential bytes")
			}
			if err := ScanForSecretPatterns(strings.NewReader(got)); err != nil {
				t.Fatalf("redacted quoted diagnostic rejected: %v", err)
			}
		})
	}
}
