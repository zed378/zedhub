package admission

import (
	"testing"
	"time"
)

// AB-13 / ADR-045: advancing either clock cannot extend gate authority.
func FuzzGateTTLMonotonic(f *testing.F) {
	f.Add(int64(2000), int64(0), int64(10000), int64(1))
	f.Add(int64(999), int64(1), int64(1301), int64(1))
	f.Add(int64(-1), int64(1000), int64(0), int64(1000))
	f.Fuzz(func(t *testing.T, deadlineMS, advanceMS, keyExpiry, wallAdvance int64) {
		deadlineMS %= int64(OfflineLeaseMax / time.Millisecond)
		advance := time.Duration(uint64(advanceMS)%uint64(OfflineLeaseMax/time.Millisecond)) * time.Millisecond
		wallAdvance = int64(uint64(wallAdvance) % uint64(OfflineLeaseMax/time.Second))
		now := time.Unix(1000, 0)
		deadline := now.Add(time.Duration(deadlineMS) * time.Millisecond)
		before := ComputeGateTTL(deadline, now, keyExpiry, 1000)
		after := ComputeGateTTL(deadline, now.Add(advance), keyExpiry, 1000+wallAdvance)
		if before < 0 || after < 0 || after > before || before > OfflineLeaseMax {
			t.Fatal("gate lifetime increased or exceeded its bounds")
		}
	})
}
