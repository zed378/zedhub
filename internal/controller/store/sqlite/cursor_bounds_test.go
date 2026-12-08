package sqlite

import (
	"encoding/base64"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

func TestAB21_PaginationCursorBounds(t *testing.T) {
	const id = "00000000-0000-0000-0000-000000000001"
	for _, tc := range []struct {
		name    string
		raw     string
		suffix  string
		wantTS  int64
		wantErr bool
	}{
		{name: "limit", raw: "-9223372036854775808:" + id, wantTS: math.MinInt64},
		{name: "limit_plus_one", raw: "-9223372036854775808:" + id, suffix: "\n", wantErr: true},
		{name: "overlong_timestamp", raw: strings.Repeat("0", 1024) + "1:" + id, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// P1-01/AB-21: no issued cursor can exceed the signed timestamp,
			// separator and canonical UUID; ignored base64 newlines count too.
			cursor := base64.RawURLEncoding.EncodeToString([]byte(tc.raw)) + tc.suffix
			ts, gotID, err := decodeTimeIDCursor(cursor)
			if tc.wantErr {
				if !errors.Is(err, store.ErrInvalidInput) {
					t.Fatalf("%d-byte cursor: error = %v, want ErrInvalidInput", len(cursor), err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if ts != tc.wantTS || gotID != (store.ID{15: 1}) {
				t.Fatalf("cursor = (%d, %s), want (%d, %s)", ts, gotID, tc.wantTS, id)
			}
		})
	}
}

func TestAB04_PaginationCursorCanonical(t *testing.T) {
	const id = "00000000-0000-0000-0000-000000000001"
	for _, ts := range []int64{math.MinInt64, -1, 0, 1, math.MaxInt64} {
		cursor := encodeTimeIDCursor(ts, store.ID{15: 1})
		gotTS, gotID, err := decodeTimeIDCursor(cursor)
		if err != nil || gotTS != ts || gotID != (store.ID{15: 1}) {
			t.Fatalf("canonical timestamp %d: got (%d, %s, %v)", ts, gotTS, gotID, err)
		}
	}
	canonical := encodeTimeIDCursor(0, store.ID{15: 1})
	for name, cursor := range map[string]string{
		"embedded_lf":           canonical[:4] + "\n" + canonical[4:],
		"embedded_cr":           canonical[:4] + "\r" + canonical[4:],
		"trailing_crlf":         canonical + "\r\n",
		"positive_sign":         base64.RawURLEncoding.EncodeToString([]byte("+0:" + id)),
		"negative_zero":         base64.RawURLEncoding.EncodeToString([]byte("-0:" + id)),
		"leading_zero":          base64.RawURLEncoding.EncodeToString([]byte("01:" + id)),
		"repeated_zero":         base64.RawURLEncoding.EncodeToString([]byte("00:" + id)),
		"negative_leading_zero": base64.RawURLEncoding.EncodeToString([]byte("-01:" + id)),
	} {
		t.Run(name, func(t *testing.T) {
			// ADR-062/AB-04: alternate cursor spellings must be rejected, not normalized.
			_, _, err := decodeTimeIDCursor(cursor)
			if !errors.Is(err, store.ErrInvalidInput) {
				t.Fatalf("noncanonical cursor accepted: error = %v, want ErrInvalidInput", err)
			}
		})
	}
}
