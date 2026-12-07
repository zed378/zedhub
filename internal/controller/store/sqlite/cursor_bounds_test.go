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
