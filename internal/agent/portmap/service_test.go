package portmap

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

var (
	gwHome  = Gateway{Addr: netip.MustParseAddr("192.168.1.1"), Source: netip.MustParseAddr("192.168.1.20")}
	extHome = netip.MustParseAddrPort("8.8.4.4:51820")
)

type call struct {
	at    time.Duration
	unmap bool
	req   Request
}

type fakeClient struct {
	f     *fixture
	proto Protocol
	mu    sync.Mutex
	m     Mapping
	err   error
	hang  bool
	calls []call
}

func (c *fakeClient) Protocol() Protocol { return c.proto }
func (c *fakeClient) set(m Mapping, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m, c.err = m, err
}
func (c *fakeClient) record(unmap bool, r Request) (Mapping, error, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, call{time.Since(c.f.start), unmap, r})
	return c.m, c.err, c.hang
}
func (c *fakeClient) Map(ctx context.Context, r Request) (Mapping, error) {
	m, err, hang := c.record(false, r)
	if hang {
		<-ctx.Done()
		return Mapping{}, ctx.Err()
	}
	if err != nil {
		return Mapping{}, err
	}
	return m, nil
}
func (c *fakeClient) Unmap(ctx context.Context, r Request) error {
	if _, _, hang := c.record(true, r); hang {
		<-ctx.Done()
	}
	return ctx.Err()
}
func (c *fakeClient) maps() (at []time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, k := range c.calls {
		if !k.unmap {
			at = append(at, k.at)
		}
	}
	return at
}
func (c *fakeClient) unmaps() (reqs []Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, k := range c.calls {
		if k.unmap {
			reqs = append(reqs, k.req)
		}
	}
	return reqs
}

type fixture struct {
	*Service
	start         time.Time
	pcp, pmp, igd *fakeClient
	mu            sync.Mutex
	gw            Gateway
	port          uint16
	mapped        netip.AddrPort
	until         time.Time
	events        []string
}

// start runs the service in the current bubble. All clients answer "not offered"
// until a test changes that.
func start(t *testing.T, setup func(*fixture)) (*fixture, func()) {
	t.Helper()
	f := &fixture{start: time.Now(), gw: gwHome, port: 51820}
	mk := func(p Protocol) *fakeClient { return &fakeClient{f: f, proto: p, err: ErrNotOffered} }
	f.pcp, f.pmp, f.igd = mk(ProtocolPCP), mk(ProtocolNATPMP), mk(ProtocolUPnP)
	if setup != nil {
		setup(f)
	}
	f.Service = New(Config{
		Clients: []Client{f.pcp, f.pmp, f.igd},
		Gateway: func() (Gateway, bool) { f.mu.Lock(); defer f.mu.Unlock(); return f.gw, f.gw.Addr.IsValid() },
		Port:    func() uint16 { f.mu.Lock(); defer f.mu.Unlock(); return f.port },
		Overlay: func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("9.9.0.0/16")} },
		OnMapped: func(a netip.AddrPort, until time.Time) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.mapped, f.until = a, until
		},
		OnEvent: func(p Protocol, r Reason) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.events = append(f.events, p.String()+":"+string(r))
		},
	})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- f.Run(ctx) }()
	synctest.Wait()
	return f, func() {
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("Run = %v", err)
		}
	}
}

func (f *fixture) change(fn func()) {
	f.mu.Lock()
	fn()
	f.mu.Unlock()
	f.NotifyBindChanged()
	synctest.Wait()
}

func (f *fixture) want(t *testing.T, mapped netip.AddrPort, events ...string) {
	t.Helper()
	synctest.Wait()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.mapped != mapped || !slices.Equal(f.events, events) {
		t.Fatalf("mapped=%v events=%v, want %v %v", f.mapped, f.events, mapped, events)
	}
}

var none netip.AddrPort

func TestService_TriesProtocolsInOrderAndStopsAtSuccess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, stop := start(t, func(f *fixture) { f.pmp.set(Mapping{extHome, time.Hour}, nil) })
		f.want(t, extHome, "nat_pmp:active")
		if len(f.pcp.maps()) != 1 || len(f.igd.maps()) != 0 {
			t.Fatal("wanted PCP once and no UPnP")
		}
		r := f.pmp.calls[0].req
		if r.Gateway != gwHome.Addr || r.Source != gwHome.Source || r.Port != 51820 || r.External.IsValid() || r.Nonce == [12]byte{} {
			t.Fatal("the request does not describe this host")
		}
		stop()
		f.want(t, none, "nat_pmp:active", "nat_pmp:removed")
		if u := f.pmp.unmaps(); len(u) != 1 || u[0].External != extHome || u[0].Nonce != r.Nonce {
			t.Fatal("the mapping was not deleted with its own data")
		}
	})
}

func TestService_RefusalEndsTheAttempt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, stop := start(t, func(f *fixture) {
			f.pcp.set(Mapping{}, ErrRefused)
			f.igd.set(Mapping{extHome, time.Hour}, nil)
		})
		defer stop()
		time.Sleep(4 * time.Minute)
		f.want(t, none, "pcp:refused")
		// Back-off of 1 and 2 minutes.
		if got, want := f.pcp.maps(), []time.Duration{0, time.Minute, 3 * time.Minute}; !slices.Equal(got, want) {
			t.Fatalf("attempts at %v, want %v", got, want)
		}
		if len(f.pmp.maps())+len(f.igd.maps()) != 0 {
			t.Fatal("another protocol was asked after a refusal")
		}
	})
}

func TestService_BackoffIsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, stop := start(t, nil)
		defer stop()
		time.Sleep(5 * time.Hour)
		at := f.igd.maps()
		if last := at[len(at)-1] - at[len(at)-2]; last != maxBackoff {
			t.Fatalf("last gap = %v, want %v", last, maxBackoff)
		}
		f.want(t, none, "none:not_offered")
	})
}

func TestService_RenewsAtHalfTheLease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, stop := start(t, func(f *fixture) { f.pcp.set(Mapping{extHome, time.Hour}, nil) })
		defer stop()
		time.Sleep(61 * time.Minute)
		f.want(t, extHome, "pcp:active")
		if got, want := f.pcp.maps(), []time.Duration{0, 30 * time.Minute, time.Hour}; !slices.Equal(got, want) {
			t.Fatalf("requests at %v, want %v", got, want)
		}
		if f.pcp.calls[1].req.External != extHome || f.pcp.calls[1].req.Nonce != f.pcp.calls[0].req.Nonce {
			t.Fatal("the renewal does not name the mapping")
		}
		if left := time.Until(f.until); left != 59*time.Minute {
			t.Fatalf("lease left = %v", left)
		}
		moved := netip.MustParseAddrPort("8.8.4.4:40000")
		f.pcp.set(Mapping{moved, time.Hour}, nil)
		time.Sleep(30 * time.Minute)
		f.want(t, moved, "pcp:active")
	})
}

func TestService_KeepsTheMappingUntilTheLeaseEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, stop := start(t, func(f *fixture) { f.pcp.set(Mapping{extHome, time.Hour}, nil) })
		defer stop()
		f.pcp.set(Mapping{}, ErrRefused)
		time.Sleep(59*time.Minute + 59*time.Second)
		f.want(t, extHome, "pcp:active")
		if n := len(f.pcp.maps()); n < 4 || n > 7 {
			t.Fatalf("%d requests in one lease", n)
		}
		time.Sleep(time.Second)
		f.want(t, none, "pcp:active", "pcp:lost")
	})
}

func TestService_NetworkChangeDeletesAndMapsAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, stop := start(t, func(f *fixture) { f.pcp.set(Mapping{extHome, time.Hour}, nil) })
		defer stop()
		first := f.pcp.calls[0].req
		other := Gateway{Addr: netip.MustParseAddr("10.0.0.1"), Source: netip.MustParseAddr("10.0.0.7")}
		f.change(func() { f.gw = other })
		f.want(t, none, "pcp:active", "pcp:removed")
		if u := f.pcp.unmaps(); len(u) != 1 || u[0].Gateway != gwHome.Addr {
			t.Fatal("the old mapping was not deleted at the old router")
		}
		time.Sleep(minAttemptGap)
		f.want(t, extHome, "pcp:active", "pcp:removed", "pcp:active")
		if r := f.pcp.calls[2].req; r.Gateway != other.Addr || r.Source != other.Source || r.External.IsValid() || r.Nonce == first.Nonce {
			t.Fatal("the new mapping reuses data of the old one")
		}
		// Without a signal the change is found by the regular check.
		f.mu.Lock()
		f.port = 0
		f.mu.Unlock()
		time.Sleep(checkInterval)
		f.want(t, none, "pcp:active", "pcp:removed", "pcp:active", "pcp:removed")
	})
}

func TestService_RefusesUnusableAddresses(t *testing.T) {
	for _, ext := range []string{"192.168.0.2:51820", "10.1.1.1:51820", "100.64.3.4:51820", "127.0.0.1:51820", "224.0.0.1:51820", "9.9.1.1:51820", "0.0.0.0:51820", "169.254.1.1:1", "[2606:4700::1]:51820", "8.8.4.4:0"} {
		t.Run(ext, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f, stop := start(t, func(f *fixture) {
					f.pcp.set(Mapping{netip.MustParseAddrPort(ext), time.Hour}, nil)
				})
				defer stop()
				f.want(t, none, "pcp:unusable")
				if u := f.pcp.unmaps(); len(u) != 1 || u[0].External.String() != ext {
					t.Fatal("the useless mapping stays in the router")
				}
				if len(f.pmp.maps()) != 0 {
					t.Fatal("another protocol cannot give another address")
				}
			})
		})
	}
}

func TestService_RenewalToAnUnusableAddressDropsTheCandidate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, stop := start(t, func(f *fixture) { f.pcp.set(Mapping{extHome, time.Hour}, nil) })
		defer stop()
		f.pcp.set(Mapping{netip.MustParseAddrPort("10.0.0.1:1"), time.Hour}, nil)
		time.Sleep(30 * time.Minute)
		f.want(t, none, "pcp:active", "pcp:unusable")
	})
}

func TestService_AsksNobodyWithoutNeed(t *testing.T) {
	for name, setup := range map[string]func(*fixture){
		"public own address": func(f *fixture) { f.gw.Source = netip.MustParseAddr("8.8.8.8") },
		"no gateway":         func(f *fixture) { f.gw = Gateway{} },
		"socket closed":      func(f *fixture) { f.port = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f, stop := start(t, setup)
				time.Sleep(time.Hour)
				stop()
				f.want(t, none)
				if len(f.pcp.calls)+len(f.pmp.calls)+len(f.igd.calls) != 0 {
					t.Fatal("a router was asked")
				}
			})
		})
	}
}

func TestService_StopIsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, stop := start(t, func(f *fixture) { f.pcp.set(Mapping{extHome, time.Hour}, nil) })
		f.pcp.mu.Lock()
		f.pcp.hang = true
		f.pcp.mu.Unlock()
		t0 := time.Now()
		stop()
		if d := time.Since(t0); d != deleteTimeout {
			t.Fatalf("stop took %v, want %v", d, deleteTimeout)
		}
		f.want(t, none, "pcp:active", "pcp:removed")
	})
}

func TestService_StopDuringARequestDeletesAPossibleGrant(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, stop := start(t, func(f *fixture) { f.pcp.hang = true })
		time.Sleep(time.Second)
		stop()
		f.want(t, none)
		if len(f.pcp.unmaps()) != 1 || len(f.pmp.calls) != 0 {
			t.Fatal("wanted one deletion and no other protocol")
		}
	})
}

func TestService_SilentAttemptIsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, stop := start(t, func(f *fixture) { f.pcp.hang = true })
		defer stop()
		time.Sleep(attemptTimeout)
		f.want(t, none, "none:not_offered")
	})
}

func TestService_RunsOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, stop := start(t, nil)
		defer stop()
		if err := f.Run(t.Context()); !errors.Is(err, ErrAlreadyRunning) {
			t.Fatalf("second Run = %v", err)
		}
	})
}

// Another router can use the same addresses, so the target alone does not show
// the change (ADR-189).
func TestService_SameAddressesInAnotherNetworkMapAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, stop := start(t, func(f *fixture) { f.pcp.set(Mapping{extHome, time.Hour}, nil) })
		defer stop()
		f.NetworkChanged()
		f.want(t, none, "pcp:active", "pcp:removed")
		time.Sleep(minAttemptGap)
		f.want(t, extHome, "pcp:active", "pcp:removed", "pcp:active")
		if f.pcp.calls[0].req.Nonce == f.pcp.calls[2].req.Nonce {
			t.Fatal("the new mapping reuses the nonce")
		}
		time.Sleep(checkInterval)
		f.want(t, extHome, "pcp:active", "pcp:removed", "pcp:active")
	})
}
