package install

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
)

// ADR-205, AB-13: taking out a peer may use the time that the lease and the own
// key leave, and nothing else may.
func TestAB13_PeerExpiryNeverPassesTheBaseDeadline(t *testing.T) {
	ctx := context.Background()
	at := func(s int64) time.Time { return time.Unix(s, 0) }
	start := func(t *testing.T) (*Installer, *harness, admission.View) {
		t.Helper()
		h := &harness{}
		i, v := setup(t, h)
		v.MonotonicDeadline, v.BaseDeadline = at(1100), at(4600)
		if err := i.Apply(ctx, v, [32]byte{2}); err != nil {
			t.Fatal(err)
		}
		v.IsSnapshot, v.PeerExpiry = false, true
		v.LeaseIssuedUnixS, v.LeaseExpiresUnixS = 0, 0
		i.clock.(*fakeClock).now = at(1095)
		return i, h, v
	}

	i, h, v := start(t)
	v.MonotonicDeadline, v.BaseDeadline = at(9000), at(9000)
	if err := i.Apply(ctx, v, [32]byte{2}); err != nil {
		t.Fatal(err)
	}
	if !h.open || !i.activeDeadlineMono.Equal(at(4600)) {
		t.Fatalf("deadline %v, want the base of the snapshot", i.activeDeadlineMono)
	}

	for name, change := range map[string]func(*admission.View){
		"other sequence":  func(v *admission.View) { v.Seq++ },
		"other epoch":     func(v *admission.View) { v.HistoryEpoch++ },
		"other revision":  func(v *admission.View) { v.PolicyRevision++ },
		"other content":   func(v *admission.View) { v.AuthDigest[0]++ },
		"other envelope":  func(v *admission.View) { v.EnvelopeDigest[0]++ },
		"no base":         func(v *admission.View) { v.BaseDeadline = time.Time{} },
		"marked snapshot": func(v *admission.View) { v.IsSnapshot, v.LeaseIssuedUnixS, v.LeaseExpiresUnixS = true, 1000, 4600 },
	} {
		i, _, v := start(t)
		change(&v)
		if err := i.Apply(ctx, v, [32]byte{2}); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if i.activeDeadlineMono.After(at(1100)) {
			t.Errorf("%s: deadline extended to %v", name, i.activeDeadlineMono)
		}
	}

	// A view from an older protocol has no base, so it cannot be extended.
	h = &harness{}
	i, v = setup(t, h)
	v.MonotonicDeadline = at(1100)
	if err := i.Apply(ctx, v, [32]byte{2}); err != nil {
		t.Fatal(err)
	}
	v.IsSnapshot, v.PeerExpiry, v.LeaseIssuedUnixS, v.LeaseExpiresUnixS, v.BaseDeadline = false, true, 0, 0, at(4600)
	if err := i.Apply(ctx, v, [32]byte{2}); !errors.Is(err, ErrSequenceMismatch) {
		t.Fatalf("older view extended: %v", err)
	}
}
