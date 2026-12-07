package install

import (
	"context"
	"errors"
	"testing"
	"time"
)

// AB-13 / ADR-045: duplicate delivery cannot bypass the installed cutoff
// while the periodic lease check has not yet observed expiration.
func TestAB13_ExpiredDuplicateClosesGate(t *testing.T) {
	for _, kind := range []string{"snapshot", "delta"} {
		for _, cutoff := range []string{"lease", "key"} {
			t.Run(kind+"/"+cutoff, func(t *testing.T) {
				h := &harness{}
				i, v := setup(t, h)
				expires := int64(4600)
				if cutoff == "key" {
					v.Self.NodeKeyExpiresUnixS = 2000
					expires = 1700 // ADR-045's five-minute key-expiry margin.
				}
				if err := i.Apply(context.Background(), v, [32]byte{2}); err != nil {
					t.Fatal(err)
				}
				if kind == "delta" {
					v.IsSnapshot = false
					v.Seq, v.BaseSeq = 2, 1
					v.LeaseIssuedUnixS, v.LeaseExpiresUnixS = 0, 0
					v.EnvelopeDigest = [32]byte{5}
					if err := i.Apply(context.Background(), v, [32]byte{2}); err != nil {
						t.Fatal(err)
					}
				}
				i.clock.(*fakeClock).now = time.Unix(expires, 0)
				h.events = nil
				if err := i.Apply(context.Background(), v, [32]byte{2}); !errors.Is(err, ErrLeaseExpired) {
					t.Fatalf("expired duplicate: got %v, want ErrLeaseExpired", err)
				}
				if h.open || i.Status().GateOpen {
					t.Fatal("expired duplicate left the installed gate open")
				}
				for _, event := range h.events {
					if event != "close" && event != "flush" {
						t.Fatalf("expired duplicate performed installation mutation %q", event)
					}
				}
			})
		}
	}
}

type splitExpiryClock struct {
	mono time.Time
	wall time.Time
}

func (c *splitExpiryClock) NowMono() time.Time { return c.mono }
func (c *splitExpiryClock) NowWall() time.Time { return c.wall }

// ADR-045 / AB-13: closing an expired gate cannot let a wall-clock rewind
// turn the installed envelope into a fresh lease on duplicate delivery.
func TestAB13_ExpiredDuplicateAfterGateClosureRejectsWallRewind(t *testing.T) {
	for _, closeBy := range []string{"check-lease", "close-on-expiry"} {
		t.Run(closeBy, func(t *testing.T) {
			h := &harness{}
			i, v := setup(t, h)
			clock := &splitExpiryClock{mono: time.Unix(1000, 0), wall: time.Unix(1000, 0)}
			i.clock = clock
			if err := i.Apply(context.Background(), v, [32]byte{2}); err != nil {
				t.Fatal(err)
			}
			clock.mono = i.activeDeadlineMono
			clock.wall = time.Unix(v.LeaseExpiresUnixS, 0)
			if closeBy == "check-lease" {
				if open, err := i.CheckLease(context.Background()); err != nil || open {
					t.Fatalf("CheckLease = %t, %v", open, err)
				}
			} else if err := i.CloseGateOnExpiry(context.Background()); err != nil {
				t.Fatal(err)
			}
			clock.wall = time.Unix(1100, 0)
			for attempt := 0; attempt < 2; attempt++ {
				h.events = nil
				if err := i.Apply(context.Background(), v, [32]byte{2}); !errors.Is(err, ErrLeaseExpired) {
					t.Errorf("attempt %d: duplicate after expiry and rewind = %v, want ErrLeaseExpired", attempt, err)
				}
				if h.open || i.Status().GateOpen {
					t.Error("expired duplicate reopened the gate")
				}
				for _, event := range h.events {
					if event != "close" && event != "flush" {
						t.Errorf("expired duplicate performed installation mutation %q", event)
					}
				}
			}
		})
	}
}
