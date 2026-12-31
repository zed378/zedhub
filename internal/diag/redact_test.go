package diag

import (
	"context"
	"errors"
	"io"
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
			if err := ScanForSecretPatterns(context.Background(), strings.NewReader(input)); err == nil {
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
			err := ScanForSecretPatterns(context.Background(), strings.NewReader(outputKind+" leaked "+synthetic))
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
	if err := ScanForSecretPatterns(context.Background(), strings.NewReader("node-synthetic-0001 operation failed")); err != nil {
		t.Fatal("safe synthetic diagnostic was rejected")
	}
}

func TestScanForSecretPatternsHonorsCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := ScanForSecretPatterns(ctx, strings.NewReader("SYNTHETIC_SECRET_hidden"))
	if err == nil || strings.Contains(err.Error(), "hidden") {
		t.Fatalf("canceled scan error = %v", err)
	}
}

func TestScanForSecretPatternsAcceptsRedactedOutput(t *testing.T) {
	value := "SYNTHETIC_KEY_VALUE"
	input := "token=" + value + " password='" + value + "' Authorization: Bearer " + value
	if err := ScanForSecretPatterns(context.Background(), strings.NewReader(Redact(input))); err != nil {
		t.Fatalf("redacted diagnostic was rejected: %v", err)
	}
	if err := ScanForSecretPatterns(context.Background(), strings.NewReader("token=REDACTED")); err == nil {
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
			if err := ScanForSecretPatterns(context.Background(), strings.NewReader(got)); err != nil {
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
			if err := ScanForSecretPatterns(context.Background(), strings.NewReader(input)); err == nil {
				t.Fatal("quoted credential assignment was not detected")
			}
			got := Redact(input)
			if strings.Contains(got, "tail") {
				t.Fatal("quoted diagnostic retained credential bytes")
			}
			if err := ScanForSecretPatterns(context.Background(), strings.NewReader(got)); err != nil {
				t.Fatalf("redacted quoted diagnostic rejected: %v", err)
			}
		})
	}
}

func TestAB21ScannerRejectsCredentialWithRedactedPrefix(t *testing.T) {
	for _, input := range []string{
		`token=[REDACTED]fixture-tail`,
		`token="[REDACTED]fixture-tail"`,
		`password='[REDACTED]fixture-tail'`,
	} {
		t.Run(input[:strings.IndexByte(input, '=')], func(t *testing.T) {
			if err := ScanForSecretPatterns(context.Background(), strings.NewReader(input)); err == nil {
				t.Fatal("credential with bytes after redaction marker was accepted")
			} else if strings.Contains(err.Error(), "fixture-tail") {
				t.Fatal("scanner error exposed credential bytes")
			}
		})
	}
	for _, input := range []string{
		`token=[REDACTED]`, `token="[REDACTED]"`, `password='[REDACTED]'`,
		`token=[REDACTED], outcome=failure`,
	} {
		if err := ScanForSecretPatterns(context.Background(), strings.NewReader(input)); err != nil {
			t.Fatalf("exact redaction marker rejected: %v", err)
		}
	}
}

func TestAB21RedactPrivateKeyBlocks(t *testing.T) {
	for _, kind := range []string{"", "RSA ", "EC ", "OPENSSH "} {
		t.Run(kind, func(t *testing.T) {
			input := "before\n-----BEGIN " + kind + "PRIVATE KEY-----\nfixture-key-body\n-----END " + kind + "PRIVATE KEY-----\nafter"
			if err := ScanForSecretPatterns(context.Background(), strings.NewReader(input)); err == nil {
				t.Fatal("private key block was not detected")
			} else if strings.Contains(err.Error(), "fixture-key-body") {
				t.Fatal("scanner error exposed private key body")
			}
			got := Redact(input)
			if got != "before\n[REDACTED]\nafter" {
				t.Fatal("private key block was not completely redacted")
			}
			if err := ScanForSecretPatterns(context.Background(), strings.NewReader(got)); err != nil {
				t.Fatalf("redacted private key block rejected: %v", err)
			}
		})
	}
}

func TestAB21ScannerSizeLimit(t *testing.T) {
	if err := ScanForSecretPatterns(context.Background(), strings.NewReader(strings.Repeat("x", maxDiagnosticBytes))); err != nil {
		t.Fatalf("boundary-sized safe output rejected: %v", err)
	}
	if err := ScanForSecretPatterns(context.Background(), strings.NewReader(strings.Repeat("x", maxDiagnosticBytes+1))); err == nil {
		t.Fatal("oversized output accepted")
	}
}

func TestAB21RedactExpansionAtScanLimit(t *testing.T) {
	const suffix = " token="
	prefix := strings.Repeat("x", maxDiagnosticBytes-len(suffix)-len(Redacted)) + suffix
	if got := Redact(prefix + "x"); got != prefix+Redacted {
		t.Fatalf("at limit: got %d bytes, want bounded context preserved", len(got))
	}
	if got := Redact("x" + prefix + "x"); got != Redacted {
		t.Fatalf("above limit: got %d bytes, want only the redaction marker", len(got))
	}
}

func TestAB21RedactSizeLimit(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "at limit",
			input: strings.Repeat("x", maxDiagnosticBytes),
			want:  strings.Repeat("x", maxDiagnosticBytes),
		},
		{
			name:  "over limit",
			input: strings.Repeat("x", maxDiagnosticBytes+1),
			want:  Redacted,
		},
		{
			name:  "private key spans limit",
			input: "-----BEGIN " + "PRIVATE KEY-----\n" + strings.Repeat("x", maxDiagnosticBytes) + "\n-----END " + "PRIVATE KEY-----",
			want:  Redacted,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Redact(tc.input); got != tc.want {
				t.Fatalf("redaction output length = %d, want %d", len(got), len(tc.want))
			}
		})
	}
}

type diagnosticFailingReader struct{}

func (diagnosticFailingReader) Read([]byte) (int, error) {
	return 0, errors.New("fixture-reader-secret")
}

func TestAB21ScannerReadFailureHidesCause(t *testing.T) {
	err := ScanForSecretPatterns(context.Background(), diagnosticFailingReader{})
	if err == nil {
		t.Fatal("failed diagnostic read accepted")
	}
	if strings.Contains(err.Error(), "fixture-reader-secret") {
		t.Fatal("reader error exposed credential bytes")
	}
}

func TestScanStopsReadingOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	r := &cancelDiagnosticReader{cancel: cancel}
	if err := ScanForSecretPatterns(ctx, r); err == nil {
		t.Fatal("canceled scan accepted")
	}
	if r.reads != 1 {
		t.Fatalf("reads after cancel: %d", r.reads)
	}
}

type cancelDiagnosticReader struct {
	cancel context.CancelFunc
	reads  int
}

func (r *cancelDiagnosticReader) Read(b []byte) (int, error) {
	r.reads++
	if r.reads == 1 {
		b[0] = 'x'
		r.cancel()
		return 1, nil
	}
	return 0, io.EOF
}

func TestAB21StandalonePreAuthTokenRedactedAndScanned(t *testing.T) {
	sample := "enroll failed presenting zhpa_0123456789abcdef0123456789abcdef"
	got := Redact(sample)
	if strings.Contains(got, "zhpa_0123456789abcdef0123456789abcdef") {
		t.Fatalf("standalone pre-auth token leaked: %q", got)
	}
	if err := ScanForSecretPatterns(context.Background(), strings.NewReader(sample)); err == nil {
		t.Fatal("scanner missed standalone pre-auth token")
	}
}

func TestScanForSecretPatternsRejectsNilInputs(t *testing.T) {
	var nilCtx context.Context
	if err := ScanForSecretPatterns(nilCtx, strings.NewReader("clean")); err == nil {
		t.Fatal("nil context accepted")
	}
	if err := ScanForSecretPatterns(context.Background(), nil); err == nil {
		t.Fatal("nil reader accepted")
	}
}

func TestAB21RedactTextJoinedToQuotedValue(t *testing.T) {
	for _, value := range []string{`"part one"tail-secret`, `""tail-secret`, `'a'"b c"tail-secret`, `start"middle tail-secret"`, `[REDACTED]"b tail-secret"`} {
		got := Redact("failed: password=" + value + ", code=7")
		if got != "failed: password="+Redacted+", code=7" {
			t.Errorf("value %q left %q", value, got)
		}
	}
	if err := ScanForSecretPatterns(context.Background(), strings.NewReader(`password="[REDACTED]"tail-secret`)); err == nil {
		t.Error("the scanner accepted text joined to the marker")
	}
	if got := Redact(`{"password":"x","user":"y"}`); got != `{"password":`+Redacted+`,"user":"y"}` {
		t.Errorf("JSON became %q", got)
	}
}
