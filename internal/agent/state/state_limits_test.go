package state

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

// TestAB04_LimitStateRecordOriginAndTotalByteBoundary verifies EncodeRecord,
// DecodeAndVerifyRecord, and NormalizeOrigin at exact MaxControllerOriginBytes /
// MaxRecordBytes and one byte over (ADR-089, AB-04).
func TestAB04_LimitStateRecordOriginAndTotalByteBoundary(t *testing.T) {
	key, rec := fixture(t)
	const prefix = "https://"
	atLimitOrigin := prefix + strings.Repeat("a", MaxControllerOriginBytes-len(prefix))
	overOrigin := atLimitOrigin + "a"

	if _, err := NormalizeOrigin(atLimitOrigin); err != nil {
		t.Fatalf("NormalizeOrigin rejected MaxControllerOriginBytes: %v", err)
	}
	if _, err := NormalizeOrigin(overOrigin); !errors.Is(err, ErrCorruptRecord) {
		t.Fatalf("NormalizeOrigin accepted MaxControllerOriginBytes+1: %v", err)
	}

	rec.ControllerOrigin = atLimitOrigin
	encoded, err := EncodeRecord(key, rec)
	if err != nil {
		t.Fatalf("EncodeRecord rejected MaxControllerOriginBytes: %v", err)
	}
	if len(encoded) != MaxRecordBytes {
		t.Fatalf("encoded length = %d, want MaxRecordBytes (%d)", len(encoded), MaxRecordBytes)
	}
	decoded, err := DecodeAndVerifyRecord(key, encoded, nil)
	if err != nil || decoded.ControllerOrigin != atLimitOrigin {
		t.Fatalf("DecodeAndVerifyRecord rejected MaxRecordBytes: %v", err)
	}

	rec.ControllerOrigin = overOrigin
	if _, err := EncodeRecord(key, rec); !errors.Is(err, ErrCorruptRecord) {
		t.Fatalf("EncodeRecord accepted MaxControllerOriginBytes+1: %v", err)
	}

	// Build a structurally consistent, HMAC-authenticated MaxRecordBytes+1 buffer so
	// rejection proves the MaxRecordBytes check itself runs rather than MAC failure.
	keyBytes, ok := key.bytes()
	if !ok {
		t.Fatal("missing test HMAC key")
	}
	overTotal := MaxRecordBytes + 1
	overBuf := make([]byte, overTotal)
	copy(overBuf[:320], encoded[:320])
	binary.BigEndian.PutUint32(overBuf[12:16], uint32(overTotal))
	binary.BigEndian.PutUint16(overBuf[320:322], uint16(len(overOrigin)))
	copy(overBuf[322:322+len(overOrigin)], overOrigin)
	mac := computeMAC(keyBytes, overBuf[:overTotal-32])
	copy(overBuf[overTotal-32:], mac[:])
	if _, err := DecodeAndVerifyRecord(key, bytes.Clone(overBuf), nil); !errors.Is(err, ErrCorruptRecord) {
		t.Fatalf("DecodeAndVerifyRecord accepted MaxRecordBytes+1: %v", err)
	}
}
