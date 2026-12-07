package install

import (
	"context"
	"errors"
	"testing"
	"time"

	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
)

// ADR-045 / AB-13: the receiver and barrier must share the receipt cutoff,
// including when conversion crosses a wall-clock second or a peer expires first.
func TestAB13_ReceiverInstallerShareReceiptDeadline(t *testing.T) {
	for _, tc := range []struct {
		name              string
		received, applied time.Time
		peerExpiry        int64
		want              time.Time
	}{
		{"next_second", time.Unix(1000, 900000000), time.Unix(1001, 100000000), 5000, time.Unix(2000, 900000000)},
		{"same_second", time.Unix(1000, 100000000), time.Unix(1000, 900000000), 5000, time.Unix(2000, 100000000)},
		{"peer_cutoff", time.Unix(1000, 0), time.Unix(1000, 0), 1400, time.Unix(1100, 0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &harness{}
			i, _ := setup(t, h)
			clock := i.clock.(*fakeClock)
			clock.now = tc.applied
			now := tc.received
			env := pathSnapshot()
			env.GetSnapshot().Peers[0].NodeKeyExpiresUnixS = tc.peerExpiry
			r, err := agentnetmap.NewReceiver(agentnetmap.ReceiverConfig{
				NetworkID: env.NetworkId, NodeID: env.RecipientNodeId, SelfNodePubKey: [32]byte{1},
				Applier: pathApplier{i}, MonoNow: func() time.Time { return now }, WallNow: func() time.Time { return now },
			})
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			if err := r.HandleNetmap(ctx, env); err != nil {
				t.Fatal(err)
			}
			if !i.activeDeadlineMono.Equal(tc.want) {
				t.Fatalf("installer cutoff = %v, want receipt cutoff %v", i.activeDeadlineMono, tc.want)
			}
			now = tc.want.Add(-time.Millisecond)
			clock.now = now
			if open, err := i.CheckLease(ctx); err != nil || !open {
				t.Fatal("installer expired before receipt cutoff")
			}
			h.events = nil
			if err := r.HandleNetmap(ctx, env); err != nil || len(h.events) != 0 {
				t.Fatal("live duplicate was rejected or reinstalled")
			}
			now, clock.now = tc.want, tc.want
			if err := r.HandleNetmap(ctx, env); !errors.Is(err, agentnetmap.ErrLeaseExpired) {
				t.Fatal("receiver suppressed expired duplicate")
			}
			if i.Status().GateOpen || h.open {
				t.Fatal("expired duplicate retained open gate")
			}
		})
	}
}

// ADR-045 / AB-13: varying receipt fractions and conversion delay must never
// shift the authenticated 1000-second fixture lease to installation time.
func FuzzAB13_ReceiptDeadlineSurvivesConversion(f *testing.F) {
	f.Add(uint32(900000000), uint16(200))
	f.Add(uint32(100000000), uint16(800))
	f.Fuzz(func(t *testing.T, nanos uint32, delayMillis uint16) {
		i, _ := setup(t, &harness{})
		received := time.Unix(1000, int64(nanos%1000000000))
		i.clock.(*fakeClock).now = received.Add(time.Duration(delayMillis) * time.Millisecond)
		env := pathSnapshot()
		r, err := agentnetmap.NewReceiver(agentnetmap.ReceiverConfig{
			NetworkID: env.NetworkId, NodeID: env.RecipientNodeId, SelfNodePubKey: [32]byte{1},
			Applier: pathApplier{i}, MonoNow: func() time.Time { return received }, WallNow: func() time.Time { return received },
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := r.HandleNetmap(t.Context(), env); err != nil {
			t.Fatal(err)
		}
		if !i.activeDeadlineMono.Equal(received.Add(1000 * time.Second)) {
			t.Fatal("conversion delay shifted receipt authority")
		}
	})
}
