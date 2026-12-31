// Package diag provides bounded helpers for keeping credentials out of diagnostics.
package diag

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
)

const (
	// Redacted replaces a value that must not be exposed in diagnostic output.
	Redacted           = "[REDACTED]"
	maxDiagnosticBytes = 1 << 20
)

var (
	// AB-21: an interrupted quoted value extends through the end of the diagnostic,
	// including whitespace and a trailing escape; never fall back to its first word.
	// Text joined to a closing quote is part of the value, as in a shell.
	credentialAssignment    = regexp.MustCompile(`(?i)(\b(?:password|passwd|session[_-]?cookie|totp[_-]?secret|token|api[_-]?(?:key|token)|pre[_-]?auth[_-]?key|private(?:[_-]?|\s+)key|node[_-]?key|machine[_-]?key|disco[_-]?key|secret|cookie|authorization)\b["']?\s*[:=]\s*)((?:"(?:\\[\s\S]|[^"\\])*(?:"|\\?\z)|'(?:\\[\s\S]|[^'\\])*(?:'|\\?\z)|\[REDACTED\]|[^\s,;\}\]"'])+)`)
	authorizationCredential = regexp.MustCompile(`(?i)(\b(?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]+`)
	preAuthToken            = regexp.MustCompile(`\bzhpa_[A-Za-z0-9_-]{4,}`)
	syntheticSecret         = regexp.MustCompile(`SYNTHETIC_SECRET_[A-Za-z0-9_-]+`)
	// AB-21: diagnostics may truncate a PEM block before its closing marker.
	privateKeyBlock = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)`)
	secretPatterns  = []*regexp.Regexp{credentialAssignment, authorizationCredential, preAuthToken, syntheticSecret, privateKeyBlock}
)

// Redact removes credential-shaped values and private-key blocks before a
// diagnostic is displayed. Callers must still avoid serializing secret-bearing
// structures because no general string filter can recognize every secret form.
func Redact(diagnostic string) string {
	// AB-21: bound regex work by the scan budget; discard oversized input as a
	// whole so truncation cannot expose part of a credential or private-key block.
	if len(diagnostic) > maxDiagnosticBytes {
		return Redacted
	}
	redacted := privateKeyBlock.ReplaceAllString(diagnostic, Redacted)
	// AB-21 / ADR-081: scrub Bearer and Basic values before an assignment can consume their scheme.
	redacted = authorizationCredential.ReplaceAllString(redacted, "${1}"+Redacted)
	redacted = credentialAssignment.ReplaceAllString(redacted, "${1}"+Redacted)
	redacted = preAuthToken.ReplaceAllString(redacted, Redacted)
	redacted = syntheticSecret.ReplaceAllString(redacted, Redacted)
	if len(redacted) > maxDiagnosticBytes {
		return Redacted
	}
	return redacted
}

// ScanForSecretPatterns fails when diagnostic output contains a recognizable
// credential or the deliberate synthetic sentinel used by the AB-21 harness.
// Its error reports only a count, never a matched value. ADR-141: it takes a
// context and callers set the deadline (5 s initial value at current callers).
// Cancellation and read failures return a fixed error without reader diagnostics.
// The caller owns output and must arrange for an in-flight Read to unblock:
// io.Reader has no cancellation method. The scan worker stops once that Read
// returns, clears its byte buffer, and never waits for the cancelled caller.
func ScanForSecretPatterns(ctx context.Context, output io.Reader) error {
	if ctx == nil || output == nil || ctx.Err() != nil {
		return errors.New("read diagnostic output")
	}
	result := make(chan error, 1)
	go func() { result <- scanForSecretPatterns(ctx, output) }()
	select {
	case <-ctx.Done():
		return errors.New("read diagnostic output")
	case err := <-result:
		if ctx.Err() != nil {
			return errors.New("read diagnostic output")
		}
		return err
	}
}

// ADR-141: check before every read so cancellation never starts a later read.
type diagnosticContextReader struct {
	ctx    context.Context
	output io.Reader
}

func (r diagnosticContextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.output.Read(p)
}

func scanForSecretPatterns(ctx context.Context, output io.Reader) error {
	data, err := io.ReadAll(io.LimitReader(diagnosticContextReader{ctx, output}, maxDiagnosticBytes+1))
	defer clear(data)
	if err != nil || ctx.Err() != nil {
		return errors.New("read diagnostic output")
	}
	if len(data) > maxDiagnosticBytes {
		return fmt.Errorf("diagnostic output exceeds %d byte scan limit", maxDiagnosticBytes)
	}
	text := string(data)
	count := 0
	for _, pattern := range secretPatterns {
		if pattern == credentialAssignment {
			count += unredactedAssignments(text)
			continue
		}
		count += len(pattern.FindAllStringIndex(text, -1))
	}
	if count != 0 {
		return fmt.Errorf("diagnostic output contains %d secret-like value(s)", count)
	}
	return nil
}

// unredactedAssignments counts credential assignments whose value is not the
// Redacted marker, so output already passed through Redact scans clean (AB-21).
func unredactedAssignments(text string) int {
	count := 0
	for _, m := range credentialAssignment.FindAllStringSubmatchIndex(text, -1) {
		// AB-21: only the complete marker is safe; a marker prefix must not
		// hide credential bytes appended by an induced diagnostic.
		value := text[m[4]:m[5]]
		if value != Redacted && value != `"`+Redacted+`"` && value != `'`+Redacted+`'` {
			count++
		}
	}
	return count
}
