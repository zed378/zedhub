package state

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// AB-21: summaries and rejection errors must not echo persisted origin or
// identity input, even when a corrupt record contains credential-shaped text.
func TestAB21_ProtectedStateDiagnosticsDoNotEchoInput(t *testing.T) {
	const canary = "synthetic-u326-private-token-cookie"
	key, rec := fixture(t)
	rec.ControllerOrigin = "https://" + canary + ".invalid"
	if summary := FormatSummary(&rec); summary == "" || strings.Contains(summary, canary) {
		t.Fatal("state summary omitted diagnostics or disclosed origin")
	}
	raw, err := EncodeRecord(key, rec)
	if err != nil {
		t.Fatal("valid synthetic state was rejected")
	}
	foreign := ExpectedBinding{ControllerOrigin: "https://foreign.invalid"}
	_, mismatch := DecodeAndVerifyRecord(key, raw, &foreign)
	if !errors.Is(mismatch, ErrIdentityMismatch) {
		t.Fatal("foreign state was not rejected")
	}

	badOrigin := rec
	badOrigin.ControllerOrigin += "\n"
	_, originErr := EncodeRecord(key, badOrigin)
	badIdentity := rec
	badIdentity.NetworkID = canary
	_, identityErr := EncodeRecord(key, badIdentity)
	_, bootErr := ParseBootID(canary)
	_, normalizedErr := NormalizeOrigin(" " + rec.ControllerOrigin)
	tampered := bytes.Clone(raw)
	tampered[322] ^= 1
	_, macErr := DecodeAndVerifyRecord(key, tampered, nil)
	if !errors.Is(macErr, ErrInvalidMAC) {
		t.Fatal("tampered state was not rejected")
	}
	for i, result := range []error{mismatch, originErr, identityErr, bootErr, normalizedErr, macErr} {
		if result == nil {
			t.Fatalf("invalid input %d was accepted", i)
		}
		for _, forbidden := range []string{canary, hex.EncodeToString([]byte(canary))} {
			if strings.Contains(result.Error(), forbidden) {
				t.Fatalf("rejection %d disclosed input", i)
			}
		}
	}
}
