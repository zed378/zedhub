package diag

import (
	"context"
	"strings"
	"testing"
)

func TestAB21RedactBasicAuthorization(t *testing.T) {
	// AB-21 / ADR-081: induced proxy errors must not expose Basic credentials.
	const fixtureValue = "Zml4dHVyZTpmaXh0dXJl"
	for _, prefix := range []string{
		"Authorization: Basic ",
		"Proxy-Authorization: Basic ",
		"authorization=basic ",
		"Proxy-Authorization: Basic\t",
	} {
		t.Run(strings.TrimSpace(prefix), func(t *testing.T) {
			input := "request failed: " + prefix + fixtureValue + ", status=407"
			if err := ScanForSecretPatterns(context.Background(), strings.NewReader(input)); err == nil {
				t.Fatal("unredacted Basic authorization was not detected")
			}
			got := Redact(input)
			if strings.Contains(got, fixtureValue) {
				t.Fatal("redacted diagnostic contains Basic fixtureValue")
			}
			if !strings.Contains(got, Redacted) || !strings.Contains(got, "status=407") {
				t.Fatal("redaction did not preserve bounded non-secret context")
			}
			if err := ScanForSecretPatterns(context.Background(), strings.NewReader(got)); err != nil {
				t.Fatal("redacted Basic authorization was rejected")
			}
		})
	}
}

func TestAB21ScannerRejectsBareBasicCredential(t *testing.T) {
	const fixtureValue = "Zml4dHVyZTpmaXh0dXJl"
	err := ScanForSecretPatterns(context.Background(), strings.NewReader("proxy authentication failed: Basic "+fixtureValue))
	if err == nil {
		t.Fatal("Basic fixtureValue without an assignment was not detected")
	}
	if strings.Contains(err.Error(), fixtureValue) {
		t.Fatal("scanner error contains Basic fixtureValue")
	}
}
