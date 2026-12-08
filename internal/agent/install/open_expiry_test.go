package install

import (
	"context"
	"errors"
	"testing"
	"time"
)

type expiryOpenFilter struct {
	fakeFilter
	clock *fakeClock
	at    time.Time
}

func (f expiryOpenFilter) OpenGate(ctx context.Context, ttl time.Duration) error {
	if err := f.fakeFilter.OpenGate(ctx, ttl); err != nil {
		return err
	}
	f.clock.now = f.at
	return nil
}

// ADR-045/055, AB-13: a gate-open acknowledgement cannot publish authority
// after the lease or key cutoff elapsed during the host transaction.
func TestAB13_ExpiryDuringGateOpenRejectsInstallation(t *testing.T) {
	for _, kind := range []string{"snapshot", "equal-reapply", "delta"} {
		for _, cutoff := range []string{"lease", "key"} {
			t.Run(kind+"/"+cutoff, func(t *testing.T) {
				h := &harness{}
				i, v := setup(t, h)
				expires := int64(4600)
				if cutoff == "key" {
					v.Self.NodeKeyExpiresUnixS = 2000
					expires = 1700 // ADR-045's five-minute key-expiry margin.
				}
				if kind != "snapshot" {
					if err := i.Apply(t.Context(), v, [32]byte{2}); err != nil {
						t.Fatal(err)
					}
					v.EnvelopeDigest = [32]byte{5}
					if kind == "equal-reapply" {
						v.HistoryEpoch++
					} else {
						v.IsSnapshot = false
						v.BaseSeq, v.Seq = v.Seq, v.Seq+1
						v.LeaseIssuedUnixS, v.LeaseExpiresUnixS = 0, 0
					}
				}
				i.filter = expiryOpenFilter{fakeFilter{h}, i.clock.(*fakeClock), time.Unix(expires, 0)}
				h.events = nil
				if err := i.Apply(t.Context(), v, [32]byte{2}); !errors.Is(err, ErrLeaseExpired) {
					t.Fatalf("expiry during gate open = %v, want ErrLeaseExpired", err)
				}
				if h.open || i.Status().GateOpen {
					t.Fatal("expiry during gate open left the gate open")
				}
				opened, closed, flushed := false, false, false
				for _, event := range h.events {
					opened = opened || event == "open"
					closed = closed || opened && event == "close"
					flushed = flushed || closed && event == "flush"
				}
				if !opened || !closed || !flushed {
					t.Fatalf("expired gate not closed and flushed after open: %v", h.events)
				}
				status := i.Status()
				if status.HasActiveSessionSnapshot || status.ActiveEpoch != 0 || status.ActiveSeq != 0 || status.ActivePolicyRevision != 0 || len(status.OwnAddresses) != 0 || status.LeaseExpiresUnixS != 0 {
					t.Fatalf("expired open published an active snapshot: %+v", status)
				}
				v.IsSnapshot = false
				v.BaseSeq, v.Seq = v.Seq, v.Seq+1
				v.LeaseIssuedUnixS, v.LeaseExpiresUnixS = 0, 0
				v.EnvelopeDigest = [32]byte{6}
				if err := i.Apply(t.Context(), v, [32]byte{2}); !errors.Is(err, ErrSnapshotRequired) {
					t.Fatalf("delta after expired open = %v, want ErrSnapshotRequired", err)
				}
			})
		}
	}
}
