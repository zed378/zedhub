package stunserver

import (
	"net/netip"
	"testing"
	"time"
)

type fakeClock struct {
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time          { return c.now }
func (c *fakeClock) Advance(d time.Duration) { c.now = c.now.Add(d) }

func TestRateLimiterPerSourceAndIPv6Slash64(t *testing.T) {
	clk := newFakeClock()
	lim := NewRateLimiter(clk.Now)

	srcA := netip.MustParseAddr("192.0.2.10")
	srcB := netip.MustParseAddr("192.0.2.11")
	for i := range int(PerSourceBurst) {
		if got := lim.Allow(srcA); got != AllowOK {
			t.Fatalf("srcA packet %d = %v, want AllowOK", i, got)
		}
	}
	if got := lim.Allow(srcA); got != AllowSourceLimited {
		t.Fatalf("srcA packet after burst = %v, want AllowSourceLimited", got)
	}
	// IPv4-mapped form maps to the exact same IPv4 /32 bucket.
	if got := lim.Allow(netip.MustParseAddr("::ffff:192.0.2.10")); got != AllowSourceLimited {
		t.Fatalf("mapped srcA = %v, want AllowSourceLimited", got)
	}
	// A distinct IPv4 source is unaffected.
	if got := lim.Allow(srcB); got != AllowOK {
		t.Fatalf("srcB = %v, want AllowOK", got)
	}

	// Refill at 10 req/s => 100 ms restores exactly 1 token.
	clk.Advance(99 * time.Millisecond)
	if got := lim.Allow(srcA); got != AllowSourceLimited {
		t.Fatalf("srcA after 99ms = %v, want AllowSourceLimited", got)
	}
	clk.Advance(1 * time.Millisecond)
	if got := lim.Allow(srcA); got != AllowOK {
		t.Fatalf("srcA after 100ms = %v, want AllowOK", got)
	}
	if got := lim.Allow(srcA); got != AllowSourceLimited {
		t.Fatalf("srcA second after 100ms = %v, want AllowSourceLimited", got)
	}

	// IPv6 addresses sharing a /64 share one bucket (Q-P201-5).
	v6A := netip.MustParseAddr("2001:db8:1:2::1")
	v6B := netip.MustParseAddr("2001:db8:1:2:ffff:ffff:ffff:9999")
	v6Other := netip.MustParseAddr("2001:db8:1:3::1")
	for i := range int(PerSourceBurst) {
		addr := v6A
		if i%2 == 1 {
			addr = v6B
		}
		if got := lim.Allow(addr); got != AllowOK {
			t.Fatalf("v6 packet %d = %v, want AllowOK", i, got)
		}
	}
	if got := lim.Allow(v6B); got != AllowSourceLimited {
		t.Fatalf("v6B after shared /64 burst = %v, want AllowSourceLimited", got)
	}
	if got := lim.Allow(v6Other); got != AllowOK {
		t.Fatalf("different /64 prefix = %v, want AllowOK", got)
	}
}

func TestRateLimiterChecksSourceBeforeGlobal(t *testing.T) {
	clk := newFakeClock()
	lim := NewRateLimiter(clk.Now)

	noisy := netip.MustParseAddr("198.51.100.1")
	for i := range int(PerSourceBurst) {
		if got := lim.Allow(noisy); got != AllowOK {
			t.Fatalf("noisy burst %d = %v", i, got)
		}
	}
	// Spam far beyond the global burst from one exhausted source.
	for range int(GlobalBurst) * 2 {
		if got := lim.Allow(noisy); got != AllowSourceLimited {
			t.Fatalf("noisy excess = %v, want AllowSourceLimited", got)
		}
	}
	// Global budget must still allow GlobalBurst - PerSourceBurst from other sources.
	remaining := int(GlobalBurst - PerSourceBurst)
	for i := range remaining {
		ip := netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 1})
		if got := lim.Allow(ip); got != AllowOK {
			t.Fatalf("clean source %d = %v, want AllowOK (global drained by noisy source?)", i, got)
		}
	}
	extra := netip.MustParseAddr("10.250.0.1")
	if got := lim.Allow(extra); got != AllowGlobalLimited {
		t.Fatalf("global exhausted = %v, want AllowGlobalLimited", got)
	}
	// Global rejection must not have consumed extra's per-source tokens.
	clk.Advance(10 * time.Millisecond) // restores 10 global tokens
	for i := range 10 {
		if got := lim.Allow(extra); got != AllowOK {
			t.Fatalf("extra after global refill %d = %v, want AllowOK", i, got)
		}
	}
}

func TestRateLimiterBoundedLRUEviction(t *testing.T) {
	t.Run("capacity one and two", func(t *testing.T) {
		clk := newFakeClock()
		lim1 := newRateLimiter(clk.Now, 1)
		a := netip.MustParseAddr("192.0.2.1")
		b := netip.MustParseAddr("192.0.2.2")
		for range int(PerSourceBurst) {
			if lim1.Allow(a) != AllowOK {
				t.Fatal("a should pass burst")
			}
		}
		if lim1.Allow(a) != AllowSourceLimited {
			t.Fatal("a should be limited")
		}
		if lim1.Allow(b) != AllowOK {
			t.Fatal("b should pass after evicting a")
		}
		if lim1.Len() != 1 || lim1.Evictions() != 1 {
			t.Fatalf("len=%d evictions=%d, want 1, 1", lim1.Len(), lim1.Evictions())
		}
		// a was evicted so it gets a fresh entry (evicting b).
		if lim1.Allow(a) != AllowOK {
			t.Fatal("a should get fresh bucket after eviction")
		}
		if lim1.Len() != 1 || lim1.Evictions() != 2 {
			t.Fatalf("len=%d evictions=%d, want 1, 2", lim1.Len(), lim1.Evictions())
		}

		// Capacity 2: touching oldest keeps it from being evicted.
		lim2 := newRateLimiter(clk.Now, 2)
		c := netip.MustParseAddr("192.0.2.3")
		for range int(PerSourceBurst) {
			_ = lim2.Allow(a)
		}
		_ = lim2.Allow(b)
		// Touch a (rate-limited request must still refresh recency).
		if lim2.Allow(a) != AllowSourceLimited {
			t.Fatal("a should still be limited")
		}
		// Insert c -> must evict b (least recently seen), NOT a.
		if lim2.Allow(c) != AllowOK {
			t.Fatal("c should pass")
		}
		if lim2.Allow(a) != AllowSourceLimited {
			t.Fatal("a was evicted instead of least recently seen b")
		}
		if lim2.Len() != 2 || lim2.Evictions() != 1 {
			t.Fatalf("len=%d evictions=%d, want 2, 1", lim2.Len(), lim2.Evictions())
		}
	})

	t.Run("default capacity 4096", func(t *testing.T) {
		clk := newFakeClock()
		lim := NewRateLimiter(clk.Now)
		total := MaxRateLimitEntries + 500
		for i := range total {
			if i%500 == 0 {
				clk.Advance(time.Second) // refill global budget so entries insert cleanly
			}
			ip := netip.AddrFrom4([4]byte{192, 0, byte(i >> 8), byte(i)})
			if got := lim.Allow(ip); got != AllowOK {
				t.Fatalf("insert %d = %v, want AllowOK", i, got)
			}
		}
		if got := lim.Len(); got != MaxRateLimitEntries {
			t.Fatalf("table len = %d, want %d", got, MaxRateLimitEntries)
		}
		if got := lim.Evictions(); got != uint64(500) {
			t.Fatalf("evictions = %d, want 500", got)
		}
	})
}

func TestRateLimiterNonMonotonicClockJump(t *testing.T) {
	clk := newFakeClock()
	lim := NewRateLimiter(clk.Now)
	src := netip.MustParseAddr("192.0.2.50")
	for range int(PerSourceBurst) {
		if lim.Allow(src) != AllowOK {
			t.Fatal("expected OK")
		}
	}
	// Move clock backward; must not grant negative/bonus tokens or panic.
	clk.Advance(-10 * time.Second)
	if got := lim.Allow(src); got != AllowSourceLimited {
		t.Fatalf("after backward clock jump = %v, want AllowSourceLimited", got)
	}
}
