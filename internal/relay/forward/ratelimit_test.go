package forward

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

func TestRateLimiterConstantsMatchSpec(t *testing.T) {
	if MaxConcurrentTLSHandshakesPerIP != 20 || MaxConcurrentTLSHandshakesGlobal != 200 {
		t.Fatalf("handshake concurrency caps mismatch")
	}
	if TLSHandshakeRatePerIP != 10 || TLSHandshakeBurstPerIP != 20 {
		t.Fatalf("TLS handshake per-IP rate mismatch")
	}
	if TLSHandshakeRateGlobal != 100 || TLSHandshakeBurstGlobal != 200 {
		t.Fatalf("TLS handshake global rate mismatch")
	}
	if AuthRatePerIP != 20 || AuthBurstPerIP != 40 {
		t.Fatalf("auth per-IP rate mismatch")
	}
	if AuthRateGlobal != 200 || AuthBurstGlobal != 400 {
		t.Fatalf("auth global rate mismatch")
	}
	if PairAdmitRateGlobal != 200 || PairAdmitBurstGlobal != 400 {
		t.Fatalf("pair admit global rate mismatch")
	}
	if PairAdmitRatePerConn != 1 || PairAdmitBurstPerConn != 49 {
		t.Fatalf("pair admit per-conn rate mismatch")
	}
	if NodeIngressFPS != 4000 || NodeIngressFPSBurst != 8000 {
		t.Fatalf("node ingress fps mismatch")
	}
	if NodeIngressBytesPerSec != 10<<20 || NodeIngressBytesBurst != 2<<20 {
		t.Fatalf("node ingress bytes mismatch")
	}
	if GlobalIngressFPS != 40000 || GlobalIngressFPSBurst != 80000 {
		t.Fatalf("global ingress fps mismatch")
	}
	if GlobalIngressBytesPerSec != 50<<20 || GlobalIngressBytesBurst != 10<<20 {
		t.Fatalf("global ingress bytes mismatch")
	}
}

func TestRateLimiter_IPv4ExactAndIPv6Slash64(t *testing.T) {
	now := time.Unix(1700000000, 0)
	lim := newLimiter(func() time.Time { return now }, defaultLimits())

	v6a := netip.MustParseAddr("2001:db8:1:2::1")
	v6b := netip.MustParseAddr("2001:db8:1:2::ffff")
	v6other := netip.MustParseAddr("2001:db8:1:3::1")

	// Exhaust IPv6 /64 handshake burst (20) across rotating interface IDs.
	for i := range int(TLSHandshakeBurstPerIP) {
		addr := v6a
		if i%2 == 1 {
			addr = v6b
		}
		if !lim.allowTLSHandshake(addr) {
			t.Fatalf("handshake %d within /64 burst denied", i)
		}
	}
	if lim.allowTLSHandshake(v6b) {
		t.Fatal("21st handshake in same /64 should be denied")
	}
	if !lim.allowTLSHandshake(v6other) {
		t.Fatal("different /64 should have its own bucket")
	}

	// Refill after 1 s allows 10 more for the first /64.
	now = now.Add(time.Second)
	for i := range int(TLSHandshakeRatePerIP) {
		if !lim.allowTLSHandshake(v6a) {
			t.Fatalf("refilled handshake %d denied", i)
		}
	}
	if lim.allowTLSHandshake(v6a) {
		t.Fatal("11th handshake after 1 s should be denied")
	}
}

func TestRateLimiter_HandshakeSlotsAndLRUEviction(t *testing.T) {
	now := time.Unix(1700000000, 0)
	lim := newLimiter(func() time.Time { return now }, defaultLimits())

	a1 := netip.MustParseAddr("192.0.2.1")
	rel := make([]func(), 0, MaxConcurrentTLSHandshakesPerIP)
	for i := range MaxConcurrentTLSHandshakesPerIP {
		release, ok := lim.acquireHandshakeSlot(a1)
		if !ok {
			t.Fatalf("slot %d for a1 denied", i)
		}
		rel = append(rel, release)
	}
	if _, ok := lim.acquireHandshakeSlot(a1); ok {
		t.Fatal("21st concurrent handshake for same IP allowed")
	}
	// Idempotent release frees exactly one slot.
	rel[0]()
	rel[0]()
	if r, ok := lim.acquireHandshakeSlot(a1); !ok {
		t.Fatal("slot after release denied")
	} else {
		rel[0] = r
	}
	if _, ok := lim.acquireHandshakeSlot(a1); ok {
		t.Fatal("double release wrongly freed two slots")
	}
	for _, r := range rel {
		r()
	}

	// Verify LRU cap on per-IP rate buckets.
	for i := range MaxRateLimitEntries + 100 {
		ip := fmt.Sprintf("198.51.%d.%d", (i/256)%256, i%256)
		_ = lim.allowTLSHandshake(netip.MustParseAddr(ip))
	}
	if got := lim.ipBucketLen(); got > MaxRateLimitEntries {
		t.Fatalf("ipBucketLen = %d, exceeds %d", got, MaxRateLimitEntries)
	}
}

func TestRateLimiter_IngressNodeAndGlobalIsolation(t *testing.T) {
	now := time.Unix(1700000000, 0)
	l := defaultLimits()
	l.nodeIngressFPS = 2
	l.nodeIngressFPSBurst = 2
	l.nodeIngressBytesPerSec = 1000
	l.nodeIngressBytesBurst = 1000
	l.globalIngressFPS = 3
	l.globalIngressFPSBurst = 3
	l.globalIngressBytesPerSec = 2000
	l.globalIngressBytesBurst = 2000
	lim := newLimiter(func() time.Time { return now }, l)

	n1 := newIngressBucket(l, now)
	n2 := newIngressBucket(l, now)

	if r := lim.allowIngress(n1, 500); r != ingressOK {
		t.Fatalf("n1[0] = %v", r)
	}
	if r := lim.allowIngress(n1, 500); r != ingressOK {
		t.Fatalf("n1[1] = %v", r)
	}
	// n1 is now out of node tokens; must NOT consume n2's global token.
	if r := lim.allowIngress(n1, 100); r != ingressRateNode {
		t.Fatalf("n1[2] = %v, want ingressRateNode", r)
	}
	if r := lim.allowIngress(n2, 500); r != ingressOK {
		t.Fatalf("n2[0] = %v, want ingressOK", r)
	}
	// Global FPS (3) is now exhausted even though n2 has node tokens.
	if r := lim.allowIngress(n2, 500); r != ingressRateGlobal {
		t.Fatalf("n2[1] = %v, want ingressRateGlobal", r)
	}
}

func TestRateLimiter_PairAdmitGlobalAndPerConn(t *testing.T) {
	now := time.Unix(1700000000, 0)
	lim := newLimiter(func() time.Time { return now }, defaultLimits())
	pc := newTokenBucket(PairAdmitBurstPerConn, now)

	for i := range int(PairAdmitBurstPerConn) {
		if !lim.allowPairAdmit(&pc) {
			t.Fatalf("pair admit %d within burst 49 denied", i)
		}
	}
	if lim.allowPairAdmit(&pc) {
		t.Fatal("50th pair admit in burst should be denied")
	}
	now = now.Add(time.Second)
	if !lim.allowPairAdmit(&pc) {
		t.Fatal("pair admit after 1 s refill denied")
	}
}
