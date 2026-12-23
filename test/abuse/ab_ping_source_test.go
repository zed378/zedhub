package abuse

import (
	"context"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zed378/zedhub/internal/agent/prober"
	"github.com/zed378/zedhub/internal/disco"
)

// AB-06, ADR-188: a captured Ping that arrives from another address makes the
// agent probe that address a few times. It gives no path and changes nothing in
// WireGuard, and the probing ends.
func TestAB06_CapturedPingFromAnotherAddressGivesNoPath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newDiscoRig(t)
		p, err := prober.New(r.Manager)
		discoOK(t, err)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go func() { _ = p.Run(ctx) }()
		p.SetPeers([]prober.PeerInput{{NodeID: abCtrlPeerUUID, HasDiscoKey: true}}, nil)
		synctest.Wait()

		pair := r.pair(t, r.peer, abCtrlNetUUID, abCtrlPeerUUID)
		captured, err := pair.Seal(disco.Plaintext{Type: disco.MessagePing, TxID: disco.TransactionID{7}, SenderBootEpoch: 3, ProbeSeq: 1})
		discoOK(t, err)
		attacker := netip.MustParseAddrPort("198.18.7.66:9")

		// count opens what the agent sent since the last call.
		count := func() (pings, pongs int) {
			for len(r.bind.sent) > 0 {
				s := <-r.bind.sent
				if s.destination != attacker.String() || len(s.data) != disco.WireBytes {
					t.Fatal("unexpected outbound datagram")
				}
				pt, err := pair.Open(s.data)
				discoOK(t, err)
				if pt.Type == disco.MessagePing {
					pings++
				} else {
					pongs++
				}
			}
			return pings, pongs
		}

		for range 3 {
			r.inject(t, attacker, captured[:])
			r.drain(t)
		}
		if pings, pongs := count(); pings != 1 || pongs != 1 {
			t.Fatalf("answers to one Ping sent three times: %d pings and %d pongs, want 1 and 1", pings, pongs)
		}
		time.Sleep(prober.LearnedTTL + time.Second)
		synctest.Wait()
		if pings, pongs := count(); pings == 0 || pings > 12 || pongs != 0 {
			t.Fatalf("probes until the expiry = %d (pongs %d), want 1 to 12", pings, pongs)
		}
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		if pings, _ := count(); pings != 0 {
			t.Fatalf("probes after the expiry = %d, want 0", pings)
		}
		if len(p.AllConfirmedPaths()) != 0 || r.Stats().Confirmed != 0 {
			t.Fatal("captured Ping gave a path")
		}
		r.checkPath(t)
	})
}
