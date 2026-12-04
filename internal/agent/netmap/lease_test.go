package netmap

import (
	"errors"
	"math"
	"testing"
	"time"
)

func TestAB13_LeaseArithmeticDoesNotWrap(t *testing.T) {
	now := time.Unix(1500, 0)
	if _, _, err := computeMonotonicLease(now, math.MaxInt64, 1000, 2000, 10000); !errors.Is(err, ErrLeaseExpired) {
		t.Fatalf("far-future wall clock revived expired authority: %v", err)
	}
	if ttl, _, err := computeMonotonicLease(now, 1500, 1000, 2000, math.MaxInt64); err != nil || ttl != 500*time.Second {
		t.Fatalf("far-future key expiry corrupted finite lease: ttl=%v err=%v", ttl, err)
	}
}
