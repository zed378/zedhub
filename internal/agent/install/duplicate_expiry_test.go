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
