package cafile

import (
	"bytes"
	"errors"
	"testing"
)

// TestAB04_LimitBundleValidPayloadByteBoundary verifies parse accepts a valid CA
// bundle padded with whitespace to MaxBytes and rejects the exact same valid
// bundle padded one byte over MaxBytes (ADR-102, AB-04, AB-10).
func TestAB04_LimitBundleValidPayloadByteBoundary(t *testing.T) {
	ca := certificate(t, true, 1)
	if len(ca) >= MaxBytes {
		t.Fatalf("synthetic CA cert (%d bytes) exceeds MaxBytes (%d)", len(ca), MaxBytes)
	}
	atLimit := append(bytes.Clone(ca), bytes.Repeat([]byte("\n"), MaxBytes-len(ca))...)
	if _, err := parse(atLimit); err != nil {
		t.Fatalf("parse rejected valid CA bundle at MaxBytes: %v", err)
	}
	over := append(bytes.Clone(atLimit), '\n')
	if pool, err := parse(over); pool != nil || !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("parse accepted valid CA bundle at MaxBytes+1: pool=%v err=%v", pool, err)
	}
}
