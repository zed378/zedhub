package netmap

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

type duplicateLeaseApplier struct {
	applies   int
	integrity []error
}

func (a *duplicateLeaseApplier) ApplyView(context.Context, CandidateView) error {
	a.applies++
	return nil
}

func (a *duplicateLeaseApplier) OnIntegrityError(_ context.Context, err error) {
	a.integrity = append(a.integrity, err)
}

// ADR-045/AB-13: duplicate suppression must not bypass the lease cutoff.
func TestAB13_ExactDuplicateCannotBypassExpiredLease(t *testing.T) {
	for _, kind := range []string{"snapshot", "delta"} {
		for _, monitored := range []bool{false, true} {
			name := kind + "/before_monitor"
			if monitored {
				name = kind + "/after_monitor"
			}
			t.Run(name, func(t *testing.T) {
				r, _, clock := peerViewReceiver(t)
				a := &duplicateLeaseApplier{}
				r.applier = a
				ctx := context.Background()
				env := peerViewSnapshot()
				if err := r.HandleNetmap(ctx, env); err != nil {
					t.Fatal(err)
				}
				if kind == "delta" {
					env = peerViewSnapshot()
					env.Seq, env.BaseSeq = 2, 1
					env.LeaseIssuedUnixS, env.LeaseExpiresUnixS = 0, 0
					env.Payload = &controlv1.NetmapEnvelope_Delta{Delta: &controlv1.NetmapDelta{FilterUpdate: &controlv1.InboundFilterUpdate{ReplaceAll: true}}}
					if err := r.HandleNetmap(ctx, env); err != nil {
						t.Fatal(err)
					}
				}
				installed := a.applies
				clock.Store(1999)
				if err := r.HandleNetmap(ctx, env); err != nil || a.applies != installed {
					t.Fatalf("valid duplicate reapplied or rejected: applies=%d err=%v", a.applies, err)
				}
				clock.Store(2000)
				if monitored && r.CheckLease(ctx) {
					t.Fatal("monitor accepted expired lease")
				}
				a.integrity = nil
				if err := r.HandleNetmap(ctx, env); !errors.Is(err, ErrLeaseExpired) {
					t.Fatalf("expired exact duplicate: got %v, want ErrLeaseExpired", err)
				}
				if len(a.integrity) != 1 || !errors.Is(a.integrity[0], ErrLeaseExpired) {
					t.Fatalf("expired duplicate did not notify applier: %v", a.integrity)
				}
				if !r.Status().LeaseExpired || len(r.AuthorizedPeers()) != 0 || a.applies != installed {
					t.Fatal("expired duplicate retained authority or reapplied the view")
				}
				clock.Store(1500)
				if err := r.HandleNetmap(ctx, env); !errors.Is(err, ErrLeaseExpired) {
					t.Fatalf("clock rewind revived expired duplicate: %v", err)
				}
			})
		}
	}
}

func TestAB13_WallRewindCannotExtendMonotonicLease(t *testing.T) {
	r, _, mono := peerViewReceiver(t)
	wall := time.Unix(1500, 0)
	r.wallNow = func() time.Time { return wall }
	env := peerViewSnapshot()
	if err := r.HandleNetmap(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	wall = wall.Add(-time.Hour)
	mono.Store(1999)
	if !r.CheckLease(t.Context()) || len(r.AuthorizedPeers()) != 1 {
		t.Fatal("lease lost before monotonic expiry")
	}
	mono.Store(2000)
	if err := r.HandleNetmap(t.Context(), env); !errors.Is(err, ErrLeaseExpired) {
		t.Fatalf("duplicate at monotonic expiry returned %v", err)
	}
	if !r.Status().LeaseExpired || len(r.AuthorizedPeers()) != 0 {
		t.Fatal("wall rewind extended peer visibility")
	}
}

func TestAB13_LeaseArithmeticDoesNotWrap(t *testing.T) {
	now := time.Unix(1500, 0)
	if _, _, err := computeMonotonicLease(now, math.MaxInt64, 1000, 2000, 10000); !errors.Is(err, ErrLeaseExpired) {
		t.Fatalf("far-future wall clock revived expired authority: %v", err)
	}
	if ttl, _, err := computeMonotonicLease(now, 1500, 1000, 2000, math.MaxInt64); err != nil || ttl != 500*time.Second {
		t.Fatalf("far-future key expiry corrupted finite lease: ttl=%v err=%v", ttl, err)
	}
}
