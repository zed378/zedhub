package install

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"sync"
	"testing"
	"time"
)

func TestAB10_StatusCopiesInstalledView(t *testing.T) {
	i, v := setup(t, &harness{})
	assertNoInstalledStatus(t, i.Status())
	v.Self.Addresses = append(v.Self.Addresses, netip.MustParsePrefix("fd12::1/128"))
	if err := i.Apply(context.Background(), v, [32]byte{2}); err != nil {
		t.Fatal(err)
	}
	want := []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32"), netip.MustParsePrefix("fd12::1/128")}
	v.Self.Addresses[0] = netip.MustParsePrefix("100.64.0.9/32")
	s := i.Status()
	if !s.GateOpen || s.ActiveEpoch != 1 || s.ActiveSeq != 1 || s.ActivePolicyRevision != 1 || s.LeaseExpiresUnixS != 4600 || !reflect.DeepEqual(s.OwnAddresses, want) {
		t.Fatalf("incorrect installed status: %+v", s)
	}
	s.OwnAddresses[0] = netip.MustParsePrefix("100.64.0.8/32")
	if got := i.Status(); !reflect.DeepEqual(got.OwnAddresses, want) {
		t.Fatalf("status aliases installed addresses: %+v", got)
	}
}

func TestAB10_StatusInvalidatedOnDetachDownAndRestart(t *testing.T) {
	for _, transition := range []string{"detach", "isolation failure", "down", "failed down", "restart"} {
		t.Run(transition, func(t *testing.T) {
			h := &harness{}
			i, v := setup(t, h)
			ctx := context.Background()
			if err := i.Apply(ctx, v, [32]byte{2}); err != nil {
				t.Fatal(err)
			}
			saved := i.Status()
			switch transition {
			case "detach", "isolation failure":
				h.fail = "apply"
				h.isolateFails = transition == "isolation failure"
				v.Seq, v.PolicyRevision = 2, 2
				v.Self.Addresses = []netip.Prefix{netip.MustParsePrefix("100.64.0.9/32")}
				v.LeaseExpiresUnixS = 4700
				if err := i.Apply(ctx, v, [32]byte{2}); !errors.Is(err, ErrFilterUnavailable) && !errors.Is(err, ErrFilterIsolationFailed) {
					t.Fatalf("expected containment error: %v", err)
				}
			case "down", "failed down":
				if transition == "failed down" {
					h.fail = "teardown"
				}
				err := i.Down(ctx)
				if (err != nil) != (transition == "failed down") {
					t.Fatalf("down error: %v", err)
				}
			case "restart":
				if err := i.Start(ctx, [32]byte{2}); err != nil {
					t.Fatal(err)
				}
			}
			got := i.Status()
			assertNoInstalledStatus(t, got)
			if got.RevisionFloor < 1 || got.IsolationFailed != (transition == "isolation failure") {
				t.Fatalf("lost safety state: %+v", got)
			}
			if !saved.GateOpen || saved.LeaseExpiresUnixS != 4600 || len(saved.OwnAddresses) != 1 {
				t.Fatalf("transition mutated previously returned status: %+v", saved)
			}
		})
	}
}

func TestAB12_StatusRevocationAndLeaseClosure(t *testing.T) {
	h := &harness{}
	r, i, _, _, clk := pathReceiver(t, h)
	ctx := context.Background()
	snapshot := pathSnapshot()
	if err := r.HandleNetmap(ctx, snapshot); err != nil {
		t.Fatal(err)
	}
	before := i.Status()
	if !before.GateOpen || before.LeaseExpiresUnixS != 2000 || len(before.OwnAddresses) != 2 {
		t.Fatalf("bad snapshot status: %+v", before)
	}
	if err := r.HandleNetmap(ctx, pathRevoke()); err != nil {
		t.Fatal(err)
	}
	after := i.Status()
	if !after.GateOpen || after.ActiveSeq != 2 || after.ActivePolicyRevision != 2 || after.LeaseExpiresUnixS != 2000 || !reflect.DeepEqual(after.OwnAddresses, before.OwnAddresses) {
		t.Fatalf("revocation status mixed views or extended lease: %+v", after)
	}
	clk.now = time.Unix(2000, 0)
	if open, err := i.CheckLease(ctx); err != nil || open {
		t.Fatalf("expiry: open=%v err=%v", open, err)
	}
	after = i.Status()
	if after.GateOpen || after.LeaseExpiresUnixS != 2000 || after.ActiveSeq != 2 {
		t.Fatalf("closed installed view lost diagnostics: %+v", after)
	}
}

func TestAB10_StatusPolicyConflictClosesInstalledView(t *testing.T) {
	i, v := setup(t, &harness{})
	ctx := context.Background()
	if err := i.Apply(ctx, v, [32]byte{2}); err != nil {
		t.Fatal(err)
	}
	v.AuthDigest = [32]byte{9}
	if err := i.Apply(ctx, v, [32]byte{2}); !errors.Is(err, ErrPolicyConflict) {
		t.Fatalf("policy conflict: %v", err)
	}
	s := i.Status()
	if s.GateOpen || s.ActiveSeq != 1 || s.ActivePolicyRevision != 1 || s.LeaseExpiresUnixS != 4600 || len(s.OwnAddresses) != 1 || s.OwnAddresses[0].String() != "100.64.0.1/32" {
		t.Fatalf("rejected policy replaced installed diagnostics: %+v", s)
	}
}

func TestAB10_AB12_StatusConcurrentTransitions(t *testing.T) {
	h := &harness{}
	i, base := setup(t, h)
	ctx := context.Background()
	stop := make(chan struct{})
	var readers sync.WaitGroup
	for range 4 {
		readers.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				s := i.Status()
				if s.HasActiveSessionSnapshot {
					if s.ActiveEpoch != s.ActiveSeq || s.ActivePolicyRevision != s.ActiveSeq || s.LeaseExpiresUnixS != 4600+int64(s.ActiveSeq) || len(s.OwnAddresses) != 1 || s.OwnAddresses[0].Addr().As4()[3] != byte(s.ActiveSeq) {
						t.Errorf("mixed installed generations: %+v", s)
						return
					}
					s.OwnAddresses[0] = netip.MustParsePrefix("100.64.0.254/32")
				} else if s.GateOpen || len(s.OwnAddresses) != 0 || s.LeaseExpiresUnixS != 0 || s.ActiveEpoch != 0 || s.ActiveSeq != 0 || s.ActivePolicyRevision != 0 {
					t.Errorf("detached status retains installed generation: %+v", s)
					return
				}
			}
		})
	}
	defer func() { close(stop); readers.Wait() }()
	for n := uint64(1); n <= 100; n++ {
		v := base
		v.HistoryEpoch, v.Seq, v.PolicyRevision = n, n, n
		v.LeaseExpiresUnixS = 4600 + int64(n)
		v.Self.Addresses = []netip.Prefix{netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, 0, byte(n)}), 32)}
		if err := i.Apply(ctx, v, [32]byte{2}); err != nil {
			t.Fatal(err)
		}
		h.fail = "close"
		if err := i.CloseGateOnExpiry(ctx); !errors.Is(err, ErrFilterUnavailable) {
			t.Fatalf("detach: %v", err)
		}
		h.fail = ""
		if err := i.Down(ctx); err != nil {
			t.Fatal(err)
		}
		if err := i.Start(ctx, [32]byte{2}); err != nil {
			t.Fatal(err)
		}
	}
}

func assertNoInstalledStatus(t *testing.T, s Status) {
	t.Helper()
	if s.GateOpen || s.HasActiveSessionSnapshot || s.ActiveEpoch != 0 || s.ActiveSeq != 0 || s.ActivePolicyRevision != 0 || len(s.OwnAddresses) != 0 || s.LeaseExpiresUnixS != 0 {
		t.Fatalf("unexpected installed status: %+v", s)
	}
}
