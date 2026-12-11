package abuse

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/diag"
)

// TestAB21_DiagnosticHarness checks only the diagnostic redaction/scanner
// helpers. It is harness coverage, not telemetry-path or runtime product coverage.
func TestAB21_DiagnosticHarness(t *testing.T) {
	canary := "SYNTHETIC_SECRET_" + "ab21_canary"
	diagnostics := []string{
		"log: request failed token=" + canary,
		"error: Authorization: Bearer " + canary,
		"metric: debug credential " + canary,
		"test report: operation failed password='" + canary + "'",
	}

	for _, diagnostic := range diagnostics {
		t.Run(strings.SplitN(diagnostic, ":", 2)[0], func(t *testing.T) {
			redacted := diag.Redact(diagnostic)
			if strings.Contains(redacted, canary) {
				t.Fatal("redacted diagnostic contains synthetic canary")
			}
			if !strings.Contains(redacted, diag.Redacted) {
				t.Fatal("redacted diagnostic does not identify removed value")
			}
			if err := diag.ScanForSecretPatterns(context.Background(), strings.NewReader(redacted)); err != nil {
				t.Fatalf("scanner rejected redacted diagnostic: %v", err)
			}

			// Failed-operation output is scanned before it can be surfaced; the
			// scanner error must not copy the synthetic value into test output.
			err := diag.ScanForSecretPatterns(context.Background(), bytes.NewBufferString(diagnostic))
			if err == nil {
				t.Fatal("scanner accepted diagnostic containing synthetic canary")
			}
			if strings.Contains(err.Error(), canary) {
				t.Fatal("scanner error contains synthetic canary")
			}
		})
	}
}
