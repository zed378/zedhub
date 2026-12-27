package prober

import (
	"net/netip"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/disco"
)

func pingFrom(t *testing.T, clk *fakeClock, fd *fakeDisco, peer, addr string) {
	t.Helper()
	prev := clk.resetCount()
	fd.sourceCh <- disco.PingSource{PeerNodeID: peer, Remote: netip.MustParseAddrPort(addr)}
	clk.waitResetAfter(t, prev)
}

func pingsTo(pings []recordedPing, addr string) int {
	n := 0
	for _, p := range pings {
		if p.dst.String() == addr {
			n++
		}
	}
	return n
}

func TestProber_LearnsAddressFromPing(t *testing.T) {
	const learned = "198.18.4.1:13060"
	p, clk, fd, stop := startProber(t)
	defer stop()
	conf, _ := confirmOnePath(t, p, clk, fd)

	pingFrom(t, clk, fd, testPeerA, learned)
	if n := pingsTo(fd.takePings(), learned); n != 1 {
		t.Fatalf("probes to the learned address = %d, want 1", n)
	}
	if paths := p.ConfirmedPaths(testPeerA); len(paths) != 1 || paths[0].Remote != conf.Remote {
		t.Fatal("a Ping alone confirmed a path")
	}

	conf.Remote, conf.ConfirmedAt, conf.RTT = netip.MustParseAddrPort(learned), clk.Now(), time.Millisecond
	fd.confirmCh <- conf
	waitFor(t, "learned path", func() bool { return len(p.ConfirmedPaths(testPeerA)) == 2 })
	if got := p.ConfirmedPaths(testPeerA)[0]; got.Remote != conf.Remote || got.Source != SourceLearned {
		t.Fatal("wrong learned path")
	}

	// A new netmap keeps the learned path, also when it publishes that address.
	for _, cands := range [][]string{{"198.18.4.1:51820", "198.18.4.7:51820"}, {"198.18.4.1:51820", learned}} {
		prev := clk.resetCount()
		p.SetPeers([]PeerInput{{NodeID: testPeerA, HasDiscoKey: true, Candidates: cands}}, nil)
		clk.waitResetAfter(t, prev)
		if len(p.ConfirmedPaths(testPeerA)) != 2 {
			t.Fatal("netmap update dropped a confirmed path")
		}
	}
	waitFor(t, "published source", func() bool { return p.ConfirmedPaths(testPeerA)[0].Source == SourceDiscovered })
}

func TestProber_LearnedAddressExpires(t *testing.T) {
	const learned = "198.18.4.1:13060"
	p, clk, fd, stop := startProber(t)
	defer stop()
	prev := clk.resetCount()
	p.SetPeers([]PeerInput{{NodeID: testPeerA, HasDiscoKey: true}}, nil)
	clk.waitResetAfter(t, prev)
	pingFrom(t, clk, fd, testPeerA, learned)

	advanceAndSettle(t, clk, LearnedTTL-time.Second)
	if pingsTo(fd.takePings(), learned) == 0 {
		t.Fatal("learned address was not probed")
	}
	pingFrom(t, clk, fd, testPeerA, learned) // seen again, so it stays
	advanceAndSettle(t, clk, LearnedTTL-time.Second)
	if pingsTo(fd.takePings(), learned) == 0 {
		t.Fatal("a new Ping did not extend the learned address")
	}
	advanceAndSettle(t, clk, DormantRetryInterval+ProbeTimeout)
	_ = fd.takePings()
	advanceAndSettle(t, clk, 10*time.Minute)
	if n := len(fd.takePings()); n != 0 {
		t.Fatalf("probes after the expiry = %d, want 0", n)
	}
}

func TestProber_PingWakesDormantCandidate(t *testing.T) {
	const addr = "198.18.4.1:51820"
	p, clk, fd, stop := startProber(t)
	defer stop()
	prev := clk.resetCount()
	p.SetPeers([]PeerInput{{NodeID: testPeerA, HasDiscoKey: true, Candidates: []string{addr}}}, nil)
	clk.waitResetAfter(t, prev)
	for p.Stats().Dormant == 0 {
		advanceAndSettle(t, clk, time.Second)
	}
	_ = fd.takePings()

	pingFrom(t, clk, fd, testPeerA, addr)
	if n := len(fd.takePings()); n != 1 {
		t.Fatalf("probes after a Ping from a dormant candidate = %d, want 1", n)
	}
	pingFrom(t, clk, fd, testPeerA, addr)
	if n := len(fd.takePings()); n != 0 {
		t.Fatalf("probes while one is open = %d, want 0", n)
	}
}

// AB-07: addresses from pings pass the same checks as published ones, stay
// within their own limit, and never replace a working path.
func TestAB07_Prober_LearnedAddressesStayBounded(t *testing.T) {
	const own = "198.18.9.9"
	p, clk, fd, stop := startProber(t, WithHostAddrs(func() []netip.Addr { return []netip.Addr{netip.MustParseAddr(own)} }))
	defer stop()
	prev := clk.resetCount()
	p.SetPeers([]PeerInput{{NodeID: testPeerA, HasDiscoKey: true}, {NodeID: testPeerB}},
		[]netip.Prefix{netip.MustParsePrefix("100.64.10.0/24")})
	clk.waitResetAfter(t, prev)

	for _, bad := range []string{own + ":51820", "100.64.10.3:51820", "127.0.0.1:51820", "224.0.0.1:51820", "169.254.169.254:80"} {
		pingFrom(t, clk, fd, testPeerA, bad)
	}
	pingFrom(t, clk, fd, testPeerB, "198.18.4.1:1000") // no disco key
	pingFrom(t, clk, fd, testPeerC, "198.18.4.1:1000") // not authorized
	if n := len(fd.takePings()); n != 0 {
		t.Fatalf("probes to refused addresses = %d, want 0", n)
	}

	good := netip.MustParseAddrPort("198.18.4.1:13060")
	pingFrom(t, clk, fd, testPeerA, good.String())
	fd.confirmCh <- disco.PathConfirmation{PeerNodeID: testPeerA, Remote: good, RTT: time.Millisecond}
	waitFor(t, "learned path", func() bool { return len(p.ConfirmedPaths(testPeerA)) == 1 })
	_ = fd.takePings()

	for i := range 40 {
		pingFrom(t, clk, fd, testPeerA, netip.AddrPortFrom(netip.MustParseAddr("198.18.7.7"), uint16(2000+i)).String())
	}
	if n := len(fd.takePings()); n == 0 || n > DestProbeBurst {
		t.Fatalf("probes to one host without time passing = %d, want 1 to %d", n, DestProbeBurst)
	}
	if paths := p.ConfirmedPaths(testPeerA); len(paths) != 1 || paths[0].Remote != good {
		t.Fatal("replayed pings replaced the working path")
	}
	// Only the newest unconfirmed address is still tried.
	advanceAndSettle(t, clk, 5*time.Second)
	_ = fd.takePings()
	advanceAndSettle(t, clk, 5*time.Second)
	pings := fd.takePings()
	if newest := pingsTo(pings, "198.18.7.7:2039"); newest == 0 || newest+pingsTo(pings, good.String()) != len(pings) {
		t.Fatal("wrong addresses probed after the evictions")
	}
}

// ADR-189: after a move a confirmed path must answer again at once, a probe from
// the old network counts for nothing, and unconfirmed learned addresses go.
func TestProber_NetworkChangeChecksPaths(t *testing.T) {
	const learned = "198.18.4.1:13060"
	for name, answers := range map[string]bool{"path works": true, "path is gone": false} {
		t.Run(name, func(t *testing.T) {
			p, clk, fd, stop := startProber(t)
			defer stop()
			conf, confirm := confirmOnePath(t, p, clk, fd)
			pingFrom(t, clk, fd, testPeerA, learned)
			advanceAndSettle(t, clk, KeepaliveInterval) // a keepalive is open
			_, _ = fd.takePings(), fd.takeCancels()

			prev := clk.resetCount()
			p.NetworkChanged()
			clk.waitResetAfter(t, prev)
			fd.waitHint(t, testPeerA)
			if c := fd.takeCancels(); len(c) == 0 {
				t.Fatal("probes of the old network are still open")
			}
			if pings := fd.takePings(); len(pings) != 1 || pings[0].dst != conf.Remote {
				t.Fatalf("%d probes after the change, want one to the confirmed path", len(pings))
			}
			if answers {
				confirm()
			}
			advanceAndSettle(t, clk, ProbeTimeout)
			waitFor(t, "result of the check", func() bool { return (len(p.ConfirmedPaths(testPeerA)) == 1) == answers })
		})
	}
}

// A controller that restarted knows no candidates until each node has published
// again, so its first netmap must not end a path that still answers.
func TestProber_UnpublishedPathIsCheckedNotDropped(t *testing.T) {
	for name, answers := range map[string]bool{"path works": true, "path is gone": false} {
		t.Run(name, func(t *testing.T) {
			p, clk, fd, stop := startProber(t)
			defer stop()
			conf, confirm := confirmOnePath(t, p, clk, fd)
			_ = fd.takePings()

			prev := clk.resetCount()
			p.SetPeers([]PeerInput{{NodeID: testPeerA, HasDiscoKey: true}}, nil)
			clk.waitResetAfter(t, prev)
			if paths := p.ConfirmedPaths(testPeerA); len(paths) != 1 || paths[0].Remote != conf.Remote {
				t.Fatalf("%d paths after the update, want the working one", len(paths))
			}
			if pings := fd.takePings(); len(pings) != 1 || pings[0].dst != conf.Remote {
				t.Fatalf("%d probes after the update, want one to the path", len(pings))
			}
			if answers {
				confirm()
			}
			advanceAndSettle(t, clk, ProbeTimeout)
			waitFor(t, "result of the check", func() bool { return (len(p.ConfirmedPaths(testPeerA)) == 1) == answers })
		})
	}
}
