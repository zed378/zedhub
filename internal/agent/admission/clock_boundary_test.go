package admission

import (
	"math"
	"testing"
	"time"
)

// ADR-045 / AB-13: extreme wall timestamps cannot overflow the key cutoff or
// revive authority, and kernel timer rounding must never extend a deadline.
func TestAB13_GateTTLClockBoundaries(t *testing.T) {
	now := time.Unix(1000, 0)
	for _, tc := range []struct {
		name      string
		remaining time.Duration
		expiry    int64
		wall      int64
		want      time.Duration
	}{
		{"negative-monotonic", -time.Nanosecond, math.MaxInt64, 1000, 0},
		{"zero-monotonic", 0, math.MaxInt64, 1000, 0},
		{"below-timer-precision", time.Millisecond - time.Nanosecond, math.MaxInt64, 1000, 0},
		{"minimum-timer", time.Millisecond, math.MaxInt64, 1000, time.Millisecond},
		{"fractional-millisecond", 2*time.Millisecond - time.Nanosecond, math.MaxInt64, 1000, time.Millisecond},
		{"below-one-second", time.Second - time.Nanosecond, math.MaxInt64, 1000, 999 * time.Millisecond},
		{"fractional-second", 2*time.Second - time.Nanosecond, math.MaxInt64, 1000, time.Second},
		{"negative-key", time.Hour, math.MinInt64, 1000, 0},
		{"zero-key", time.Hour, 0, 1000, 0},
		{"key-at-margin", time.Hour, 300, math.MinInt64, 0},
		{"key-at-cutoff", time.Hour, 1300, 1000, 0},
		{"key-one-second-left", time.Hour, 1301, 1000, time.Second},
		{"wall-jump-forward", time.Hour, math.MaxInt64, math.MaxInt64, 0},
		{"wall-jump-backward", time.Hour, math.MaxInt64, math.MinInt64, time.Hour},
		{"lease-ceiling", 48 * time.Hour, math.MaxInt64, math.MinInt64, 24 * time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ComputeGateTTL(now.Add(tc.remaining), now, tc.expiry, tc.wall); got != tc.want {
				t.Fatalf("gate lifetime = %v, want %v", got, tc.want)
			}
		})
	}
}

// ADR-045 / AB-04 / AB-13: second-based arithmetic at the int64 ceiling
// must preserve the lease/key minimum before conversion into a duration.
func TestAB13_SnapshotTimestampBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name string
		wall int64
		want time.Duration
	}{
		{"clock-at-issue", math.MaxInt64 - 86400, 86100 * time.Second},
		{"clock-behind", math.MinInt64, 86100 * time.Second},
		{"clock-one-second-before-cutoff", math.MaxInt64 - 301, time.Second},
		{"clock-at-cutoff", math.MaxInt64 - 300, 0},
		{"clock-at-expiry", math.MaxInt64, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			view, local := candidate()
			view.LeaseIssuedUnixS = math.MaxInt64 - 86400
			view.LeaseExpiresUnixS = math.MaxInt64
			view.Self.NodeKeyExpiresUnixS = math.MaxInt64
			for i := range view.Peers {
				view.Peers[i].NodeKeyExpiresUnixS = math.MaxInt64
			}
			validated, err := ValidateView(view, local)
			if err != nil {
				t.Fatal(err)
			}
			received := time.Unix(1000, 0)
			deadline, ok := ComputeSnapshotDeadline(validated, received, tc.wall)
			if tc.want == 0 {
				if ok || !deadline.IsZero() {
					t.Fatal("expired snapshot retained authority")
				}
				return
			}
			if !ok || deadline.Sub(received) != tc.want {
				t.Fatalf("snapshot lifetime = %v (valid=%v), want %v", deadline.Sub(received), ok, tc.want)
			}
		})
	}
}
