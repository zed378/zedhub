package abuse_test

import (
	"testing"

	"github.com/zed378/zedhub/internal/agent/relayclient"
)

// The relay sees who talks to whom (AB-09 residual metadata). This test covers
// what it must not do: change, report or answer for the packets it forwards.
func TestAB09_RelayForward_NoPlaintextOrIdentifiers(t *testing.T) {
	l := newForwardLab(t)
	a, b, offline := newForwardNode(t), newForwardNode(t), newForwardNode(t)
	canary := []byte("synthetic-relay-canary-0123456789abcdef-payload")

	receiver := l.client(func() relayclient.Config {
		cfg := l.config(b, a, l.wire(b, a))
		cfg.AuthorizedPeer = func(key [relayclient.PeerKeySize]byte) bool { return key == a.key }
		return cfg
	}())
	_ = l.ensure(receiver, a, nil)
	sender := l.connect(a, b)
	l.send(sender, b, canary)
	packet := l.receive(receiver, a, canary)

	quiet := newForwardNode(t)
	s := l.stream(quiet, offline)
	s.send(offline, canary)
	waitCounter(t, func() bool { return l.server.Stats().DroppedDstOffline == 1 }, "packet to an absent peer was not dropped")
	// A notice would tell the sender who is online (ADR-178).
	s.quiet()

	forwardLeaks(t, l.outputs(packet, sender, receiver), canary, a.key[:], b.key[:], offline.key[:],
		[]byte(a.id), []byte(b.id), []byte(offline.id), []byte(a.network), []byte(l.entry.RelayId), []byte(l.ln.Addr().String()))
}
