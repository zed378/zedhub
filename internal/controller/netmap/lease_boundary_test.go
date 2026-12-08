package netmap

import (
	"math"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestAB13_SnapshotLeaseClockBoundaries(t *testing.T) {
	// ADR-045 / ADR-051: the earlier of the lease and key cutoffs remains
	// representable even when adding the maximum lease would overflow.
	for _, tc := range []struct {
		name                  string
		issued, keyExpiry     int64
		wantIssued, wantUntil int64
		wantCode              codes.Code
	}{
		{"full lease", 1000, 200000, 1000, 87400, codes.OK},
		{"key cutoff", 1000, 1301, 1000, 1001, codes.OK},
		{"at key cutoff", 1000, 1300, 0, 0, codes.PermissionDenied},
		{"zero clock", 0, 1000, 1, 700, codes.OK},
		{"negative clock", math.MinInt64, 1000, 1, 700, codes.OK},
		{"negative expiry", 1000, math.MinInt64, 0, 0, codes.PermissionDenied},
		{"last safe full lease sum", math.MaxInt64 - 86400, math.MaxInt64, math.MaxInt64 - 86400, math.MaxInt64 - 300, codes.OK},
		{"overflowing full lease sum", math.MaxInt64 - 86399, math.MaxInt64, math.MaxInt64 - 86399, math.MaxInt64 - 300, codes.OK},
		{"last second before key cutoff", math.MaxInt64 - 301, math.MaxInt64, math.MaxInt64 - 301, math.MaxInt64 - 300, codes.OK},
		{"maximum key cutoff", math.MaxInt64 - 300, math.MaxInt64, 0, 0, codes.PermissionDenied},
		{"maximum clock", math.MaxInt64, math.MaxInt64, 0, 0, codes.PermissionDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issued, until, err := computeSnapshotLease(tc.issued, tc.keyExpiry)
			if status.Code(err) != tc.wantCode || issued != tc.wantIssued || until != tc.wantUntil {
				t.Fatalf("lease = (%d, %d, %v), want (%d, %d, %s)", issued, until, err, tc.wantIssued, tc.wantUntil, tc.wantCode)
			}
		})
	}
}
