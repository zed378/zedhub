package identity

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

// TestAB04_LimitIdentityAndPendingValidPayloadByteBoundary verifies Parse and
// ParsePending accept valid JSON padded to MaxBytes and reject the same valid
// JSON padded to MaxBytes+1 (ADR-101, ADR-105, AB-04).
func TestAB04_LimitIdentityAndPendingValidPayloadByteBoundary(t *testing.T) {
	idAtLimit := append([]byte(validJSON), bytes.Repeat([]byte(" "), MaxBytes-len(validJSON))...)
	if _, err := Parse(idAtLimit); err != nil {
		t.Fatalf("Parse rejected valid identity at MaxBytes: %v", err)
	}
	if _, err := Parse(append(bytes.Clone(idAtLimit), ' ')); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Parse accepted valid identity at MaxBytes+1")
	}

	pendingAtLimit := append([]byte(pendingJSON), bytes.Repeat([]byte(" "), MaxBytes-len(pendingJSON))...)
	if _, err := ParsePending(pendingAtLimit); err != nil {
		t.Fatalf("ParsePending rejected valid pending record at MaxBytes: %v", err)
	}
	if _, err := ParsePending(append(bytes.Clone(pendingAtLimit), ' ')); !errors.Is(err, ErrInvalid) {
		t.Fatalf("ParsePending accepted valid pending record at MaxBytes+1")
	}
}

// TestAB04_LimitIdentityClientOpIDParseBoundary verifies the hardcoded 128-byte
// client_op_id bound in validBinding (identity.go:64) on the Parse/ParsePending
// paths, not only Encode/EncodePending (ADR-061, AB-04).
func TestAB04_LimitIdentityClientOpIDParseBoundary(t *testing.T) {
	const maxClientOpIDBytes = 128
	okB64 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xab}, maxClientOpIDBytes))
	overB64 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xab}, maxClientOpIDBytes+1))

	if _, err := Parse([]byte(strings.Replace(validJSON, `"AP+A"`, `"`+okB64+`"`, 1))); err != nil {
		t.Fatalf("Parse rejected client_op_id at 128 bytes: %v", err)
	}
	if _, err := Parse([]byte(strings.Replace(validJSON, `"AP+A"`, `"`+overB64+`"`, 1))); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Parse accepted client_op_id at 129 bytes")
	}
	if _, err := ParsePending([]byte(strings.Replace(pendingJSON, `"AP+A"`, `"`+okB64+`"`, 1))); err != nil {
		t.Fatalf("ParsePending rejected client_op_id at 128 bytes: %v", err)
	}
	if _, err := ParsePending([]byte(strings.Replace(pendingJSON, `"AP+A"`, `"`+overB64+`"`, 1))); !errors.Is(err, ErrInvalid) {
		t.Fatalf("ParsePending accepted client_op_id at 129 bytes")
	}
}
