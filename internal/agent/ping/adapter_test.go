package ping

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type probeAuthorization func(context.Context, netip.Addr) (context.Context, error)

func (f probeAuthorization) ProbeContext(ctx context.Context, target netip.Addr) (context.Context, error) {
	return f(ctx, target)
}

func authorizedAdapter(t *testing.T, lifetime, scope context.Context) *Adapter {
	t.Helper()
	a, err := NewAdapter(lifetime, func() string { return "zhlab-wg" }, probeAuthorization(func(context.Context, netip.Addr) (context.Context, error) {
		return scope, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestAB05_AdapterBoundsConcurrentSockets(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		scope, revoke := context.WithTimeout(context.Background(), time.Hour)
		defer revoke()
		a := authorizedAdapter(t, context.Background(), scope)
		entered := make(chan struct{}, 16)
		a.probe = func(ctx context.Context, _ string, _ netip.Addr, _ uint32, _ time.Duration) ([]Result, error) {
			entered <- struct{}{}
			<-ctx.Done()
			return nil, ctx.Err()
		}
		done := make(chan error, 16)
		for range 16 {
			go func() {
				_, err := a.Probe(context.Background(), netip.MustParseAddr("100.64.0.2"), IPv4, 1, time.Second)
				done <- err
			}()
		}
		for range 16 {
			<-entered
		}
		if _, err := a.Probe(context.Background(), netip.MustParseAddr("100.64.0.2"), IPv4, 1, time.Second); !errors.Is(err, ErrProbeBusy) {
			t.Fatalf("excess probe was not refused: %v", err)
		}
		revoke()
		for range 16 {
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatalf("revoked probe: %v", err)
			}
		}
	})
}

func TestAB05_AdapterCancelsOwnedProbe(t *testing.T) {
	for _, cause := range []string{"request", "down", "revocation", "lease", "duration"} {
		t.Run(cause, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				request, cancelRequest := context.WithCancel(context.Background())
				defer cancelRequest()
				lifetime, down := context.WithCancel(context.Background())
				defer down()
				lease := time.Hour
				if cause == "lease" {
					lease = time.Second
				}
				scope, revoke := context.WithTimeout(context.Background(), lease)
				defer revoke()
				a := authorizedAdapter(t, lifetime, scope)
				entered := make(chan struct{})
				a.probe = func(ctx context.Context, ifname string, target netip.Addr, count uint32, timeout time.Duration) ([]Result, error) {
					if ifname != "zhlab-wg" || target != netip.MustParseAddr("fd00::2") || count != 2 || timeout != time.Second {
						return nil, ErrInvalidOptions
					}
					close(entered)
					<-ctx.Done()
					return []Result{{Status: StatusTimeout}}, ctx.Err()
				}
				done := make(chan error, 1)
				go func() {
					_, err := a.Probe(request, netip.MustParseAddr("fd00::2"), IPv6, 2, time.Second)
					done <- err
				}()
				<-entered
				switch cause {
				case "request":
					cancelRequest()
				case "down":
					down()
				case "revocation":
					revoke()
				}
				want := context.Canceled
				if cause == "lease" || cause == "duration" {
					want = context.DeadlineExceeded
				}
				if err := <-done; !errors.Is(err, want) {
					t.Fatalf("cancellation failed: %v", err)
				}
			})
		})
	}
}

func TestAB21_AdapterRejectsUnsafeInputsAndSanitizesErrors(t *testing.T) {
	if _, err := NewAdapter(context.Background(), func() string { return "../SYNTHETIC_SECRET" }, nil); !errors.Is(err, ErrInterfaceRequired) {
		t.Fatal("unsafe interface accepted")
	}
	scope, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	a := authorizedAdapter(t, context.Background(), scope)
	for _, tt := range []struct {
		family Family
		count  uint32
	}{{IPv6, 1}, {Family(9), 1}, {IPv4, 21}} {
		if _, err := a.Probe(context.Background(), netip.MustParseAddr("100.64.0.2"), tt.family, tt.count, time.Second); !errors.Is(err, ErrInvalidOptions) {
			t.Fatalf("invalid options accepted: %v", err)
		}
	}
	a.probe = func(context.Context, string, netip.Addr, uint32, time.Duration) ([]Result, error) {
		return nil, errors.New("SYNTHETIC_SECRET_SOCKET_PATH")
	}
	_, err := a.Probe(context.Background(), netip.MustParseAddr("100.64.0.2"), IPv4, 1, time.Second)
	if !errors.Is(err, ErrProbeFailed) || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
		t.Fatal("socket error disclosed")
	}
	for _, auth := range []probeAuthorization{
		func(context.Context, netip.Addr) (context.Context, error) {
			return nil, errors.New("SYNTHETIC_SECRET_AUTH")
		},
		func(context.Context, netip.Addr) (context.Context, error) { return nil, nil },
		func(context.Context, netip.Addr) (context.Context, error) { return context.Background(), nil },
	} {
		a, err := NewAdapter(context.Background(), func() string { return "zhlab-wg" }, auth)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.Probe(context.Background(), netip.MustParseAddr("100.64.0.2"), IPv4, 1, time.Second); !errors.Is(err, ErrProbeUnauthorized) {
			t.Fatal("invalid authorization lifetime accepted")
		}
	}
}

func TestAdapterPreservesResultsAndReleasesCapacity(t *testing.T) {
	scope, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	a := authorizedAdapter(t, context.Background(), scope)
	a.probe = func(ctx context.Context, ifname string, target netip.Addr, count uint32, timeout time.Duration) ([]Result, error) {
		if ctx.Err() != nil || ifname != "zhlab-wg" || target != netip.MustParseAddr("100.64.0.2") || count != 1 || timeout != time.Second {
			return nil, ErrInvalidOptions
		}
		return []Result{{Sequence: 1, PeerIP: target, RTT: 2 * time.Millisecond, Status: StatusOK}}, nil
	}
	for range 17 {
		results, err := a.Probe(context.Background(), netip.MustParseAddr("100.64.0.2"), IPv4, 1, time.Second)
		if err != nil || len(results) != 1 || results[0].RTT != 2*time.Millisecond || results[0].Status != StatusOK {
			t.Fatalf("successful probe lost its result or capacity: %v, %v", results, err)
		}
	}
}
