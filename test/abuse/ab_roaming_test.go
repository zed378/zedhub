package abuse

import (
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

// move tells the agent parts of one node that the host changed network.
func (s *upgradeStack) move() {
	s.prober.NetworkChanged()
	s.paths.NetworkChanged(func(_, _ net.Addr) bool { return true })
}

func (s *upgradeStack) probes() int {
	s.disco.mu.Lock()
	defer s.disco.mu.Unlock()
	n := 0
	for _, c := range s.disco.probed {
		n += c
	}
	return n
}

// AB-06: a path that was confirmed in the old network carries traffic only while
// it answers in the new one, and a forged confirmation does not replace it.
func TestAB06_Roaming_OldPathNeedsANewAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := startUpgradeStack(t, []string{upgradeAddr}, nil)
		s.disco.setAlive(upgradeAddr, true)
		s.expect(20*time.Second, 0, upgradeAddr)

		s.move()
		s.expect(3*time.Second, 0, upgradeAddr) // it still answers

		s.disco.setAlive(upgradeAddr, false)
		s.move()
		s.disco.confirm(upgradePeer, netip.MustParseAddrPort(upgradeOther))
		s.expect(3*time.Second, 1)
		s.expect(time.Minute, 1)
	})
}

// AB-10: a move without the relay and without an answering path sends nothing.
func TestAB10_Roaming_NoPathSendsNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := startUpgradeStack(t, []string{upgradeAddr}, nil)
		s.disco.setAlive(upgradeAddr, true)
		s.expect(20*time.Second, 0, upgradeAddr)

		s.relay.setUp(false)
		s.disco.setAlive(upgradeAddr, false)
		s.move()
		s.expect(3*time.Second, 0)
		s.move()
		s.expect(time.Minute, 0)

		s.relay.setUp(true)
		s.move()
		s.expect(3*time.Second, 1)
	})
}

// AB-05: a flapping network, already limited to one reaction per 2 s, does not
// multiply the probes to a peer that does not answer.
func TestAB05_Roaming_FlappingKeepsProbesBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := startUpgradeStack(t, []string{upgradeAddr}, nil)
		s.expect(time.Minute, 1)
		before := s.probes()
		const moves = 30
		for range moves {
			s.move()
			s.expect(2*time.Second, 1)
		}
		// One probe per move and a few retries between the moves.
		if got := s.probes() - before; got < moves || got > 5*moves {
			t.Fatalf("%d probes for %d moves", got, moves)
		}
	})
}
