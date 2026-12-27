package prober

import (
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zed378/zedhub/internal/agent/disco"
)

func publishCandidates(p *Prober, addrs ...string) {
	p.SetPeers([]PeerInput{{NodeID: testPeerA, HasDiscoKey: true, Candidates: addrs}}, nil)
	synctest.Wait()
}

func TestProber_UnpublishedUsesFreedLearnedSlots(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, clk, fd, stop := startProber(t)
		defer stop()
		old, _ := confirmOnePath(t, p, clk, fd)
		addrs := []string{"198.18.5.1:51820", "198.18.5.2:51820"}
		for _, addr := range addrs {
			pingFrom(t, clk, fd, testPeerA, addr)
			fd.confirmCh <- disco.PathConfirmation{PeerNodeID: testPeerA, Remote: netip.MustParseAddrPort(addr), RTT: 20 * time.Millisecond}
			synctest.Wait()
		}
		if len(p.ConfirmedPaths(testPeerA)) != 3 {
			t.Fatal("expected two confirmed learned paths alongside the published path")
		}
		advanceAndSettle(t, clk, KeepaliveInterval)
		publishCandidates(p, addrs...)
		paths := p.ConfirmedPaths(testPeerA)
		if p.globalInFlight != len(paths) || p.peers[testPeerA].inFlight != len(paths) {
			t.Fatal("open keepalives no longer match the retained paths")
		}
		if len(paths) != 3 || paths[0].Remote != old.Remote || paths[0].Source != SourceLearned {
			t.Fatal("lost the fastest path even though both learned addresses became published")
		}
	})
}

func TestProber_UnpublishedRanksOnlyAllowedPaths(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, clk, fd, stop := startProber(t)
		defer stop()
		old, _ := confirmOnePath(t, p, clk, fd)
		publishCandidates(p, old.Remote.String(), "198.18.5.1:51820", "198.18.5.2:51820")
		for _, ping := range fd.takePings() {
			fd.confirmCh <- disco.PathConfirmation{PeerNodeID: testPeerA, Remote: ping.dst, RTT: time.Millisecond}
		}
		synctest.Wait()
		if len(p.ConfirmedPaths(testPeerA)) != 3 {
			t.Fatal("expected three confirmed paths before overlay change")
		}
		p.SetPeers([]PeerInput{{NodeID: testPeerA, HasDiscoKey: true}}, []netip.Prefix{netip.MustParsePrefix("198.18.5.0/24")})
		synctest.Wait()
		if paths := p.ConfirmedPaths(testPeerA); len(paths) != 1 || paths[0].Remote != old.Remote {
			t.Fatal("two forbidden paths displaced the only usable path")
		}
	})
}

func TestProber_UnpublishedDuringKeepalive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, clk, fd, stop := startProber(t)
		defer stop()
		old, _ := confirmOnePath(t, p, clk, fd)
		advanceAndSettle(t, clk, KeepaliveInterval+ProbeTimeout/2)
		publishCandidates(p, "198.18.5.1:51820")
		if pingsTo(fd.takePings(), old.Remote.String()) != 1 || len(p.ConfirmedPaths(testPeerA)) != 1 {
			t.Fatal("replacement list dropped the open keepalive or duplicated it")
		}
		advanceAndSettle(t, clk, ProbeTimeout/2)
		if len(p.ConfirmedPaths(testPeerA)) != 0 {
			t.Fatal("old path survived its original probe deadline")
		}
	})
}

func TestProber_UnpublishedCheckWithFullNewBatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, clk, fd, stop := startProber(t)
		defer stop()
		old, _ := confirmOnePath(t, p, clk, fd)
		advanceAndSettle(t, clk, time.Second)
		publishCandidates(p, "198.18.5.1:51820", "198.18.5.2:51820", "198.18.5.3:51820", "198.18.5.4:51820")
		first := fd.takePings()
		advanceAndSettle(t, clk, ProbeTimeout)
		if len(p.ConfirmedPaths(testPeerA)) != 0 {
			t.Errorf("silent path still confirmed after %v; %d checks in first batch of %d probes", ProbeTimeout, pingsTo(first, old.Remote.String()), len(first))
		}
		advanceAndSettle(t, clk, ProbeTimeout)
		if len(p.ConfirmedPaths(testPeerA)) != 0 {
			t.Fatal("old path survived a second probe interval")
		}
	})
}

func TestProber_PeerMovesAfterUnpublishedCheck(t *testing.T) {
	for _, mode := range []string{"idle", "stalled"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p, clk, fd, stop := startProber(t)
				defer stop()
				old, confirm := confirmOnePath(t, p, clk, fd)
				publishCandidates(p)
				confirm()
				publishCandidates(p, "198.18.5.1:51820")
				wait := ConfirmedStaleTimeout
				if mode == "stalled" {
					advanceAndSettle(t, clk, 5*time.Second)
					checkPath(t, p, clk, old.Remote)
					wait = ProbeTimeout
				}
				advanceAndSettle(t, clk, wait-time.Millisecond)
				if len(p.ConfirmedPaths(testPeerA)) != 1 {
					t.Fatal("already learned path expired early")
				}
				advanceAndSettle(t, clk, time.Millisecond)
				if len(p.ConfirmedPaths(testPeerA)) != 0 {
					t.Fatal("silent learned path survived its deadline")
				}
			})
		})
	}
}

func TestProber_UnpublishedAdminEndpoint(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, clk, fd, stop := startProber(t)
		defer stop()
		old, confirm := confirmOnePath(t, p, clk, fd)
		p.SetPeers([]PeerInput{{NodeID: testPeerA, HasDiscoKey: true, AdminEndpoint: old.Remote.String()}}, nil)
		synctest.Wait()
		if paths := p.ConfirmedPaths(testPeerA); len(paths) != 1 || paths[0].Source != SourceAdminEndpoint {
			t.Fatal("endpoint was not pinned")
		}
		publishCandidates(p)
		if pingsTo(fd.takePings(), old.Remote.String()) != 1 {
			t.Fatal("withdrawn endpoint was not checked")
		}
		confirm()
		advanceAndSettle(t, clk, ProbeTimeout)
		if paths := p.ConfirmedPaths(testPeerA); len(paths) != 1 || paths[0].Source != SourceLearned {
			t.Fatal("answering endpoint did not survive as learned")
		}
	})
}

func TestProber_UnpublishedInvalidation(t *testing.T) {
	for _, reason := range []string{"overlay", "own address", "own address at peer update", "key lost"} {
		t.Run(reason, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var own []netip.Addr
				p, clk, fd, stop := startProber(t, WithHostAddrs(func() []netip.Addr { return own }))
				defer stop()
				old, confirm := confirmOnePath(t, p, clk, fd)
				publishCandidates(p)
				confirm()
				synctest.Wait()
				if paths := p.ConfirmedPaths(testPeerA); len(paths) != 1 || paths[0].Source != SourceLearned {
					t.Fatal("expected a retained learned path before invalidation")
				}
				switch reason {
				case "overlay":
					p.SetPeers([]PeerInput{{NodeID: testPeerA, HasDiscoKey: true}}, []netip.Prefix{netip.MustParsePrefix("198.18.4.0/24")})
				case "own address":
					own = []netip.Addr{old.Remote.Addr()}
					p.NetworkChanged()
				case "own address at peer update":
					advanceAndSettle(t, clk, HostAddrsCacheTTL)
					own = []netip.Addr{old.Remote.Addr()}
					publishCandidates(p)
				case "key lost":
					p.SetPeers([]PeerInput{{NodeID: testPeerA}}, nil)
				}
				synctest.Wait()
				if p.peers[testPeerA].candidate(old.Remote) != nil {
					t.Fatal("invalidated address is still a candidate")
				}
				if len(p.ConfirmedPaths(testPeerA)) != 0 {
					t.Fatal("invalidated path still visible to the selector")
				}
			})
		})
	}
}
