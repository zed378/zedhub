package loginlimit

import (
	"fmt"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testLimiter(t *testing.T, now func() time.Time) *Limiter {
	t.Helper()
	l, err := New(now)
	if err != nil {
		t.Fatal("could not initialize limiter")
	}
	return l
}

func TestAB25_LoginAttemptsAreLimited(t *testing.T) {
	now := time.Time{}
	l := testLimiter(t, func() time.Time { return now })
	addr := netip.MustParseAddr("192.0.2.1")
	for range attemptLimit {
		if retry, ok := l.AllowAccount("owner"); !ok || retry != 0 {
			t.Fatal("account refused too early")
		}
	}
	if retry, ok := l.AllowAccount("owner"); ok || retry != window {
		t.Fatal("missing account limit")
	}
	for range attemptLimit {
		if retry, ok := l.AllowSource(addr); !ok || retry != 0 {
			t.Fatal("source shared the account budget")
		}
	}
	if retry, ok := l.AllowSource(netip.MustParseAddr("::ffff:192.0.2.1")); ok || retry != window {
		t.Fatal("mapped address bypassed source limit")
	}
	if _, ok := l.AllowSource(addr.Next()); !ok {
		t.Fatal("different IPv4 address refused")
	}
	if _, ok := l.AllowAccount("other"); !ok {
		t.Fatal("different account refused")
	}
	now = now.Add(window - time.Nanosecond)
	if retry, ok := l.AllowAccount("owner"); ok || retry != time.Nanosecond {
		t.Fatal("incorrect remaining wait")
	}
	now = now.Add(time.Nanosecond)
	for range attemptLimit {
		if _, ok := l.AllowAccount("owner"); !ok {
			t.Fatal("account did not refill")
		}
		if _, ok := l.AllowSource(addr); !ok {
			t.Fatal("source did not refill")
		}
	}
}

func TestSlidingWindowAndClockRollback(t *testing.T) {
	now := time.Time{}
	l := testLimiter(t, func() time.Time { return now })
	const stagger = window / attemptLimit
	for range attemptLimit {
		if _, ok := l.AllowAccount("owner"); !ok {
			t.Fatal("attempt refused too early")
		}
		now = now.Add(stagger)
	}
	if _, ok := l.AllowAccount("owner"); !ok {
		t.Fatal("oldest attempt did not expire")
	}
	now = now.Add(-window)
	if _, ok := l.AllowAccount("owner"); ok {
		t.Fatal("rollback granted another attempt")
	}
	now = now.Add(window)
	if retry, ok := l.AllowAccount("owner"); ok || retry != stagger {
		t.Fatal("catching up granted another attempt")
	}
}

func TestSourcePrefix(t *testing.T) {
	l := testLimiter(t, func() time.Time { return time.Time{} })
	addr := netip.MustParseAddr("2001:db8::1")
	for range attemptLimit {
		if _, ok := l.AllowSource(addr); !ok {
			t.Fatal("source refused too early")
		}
		addr = addr.Next()
	}
	if _, ok := l.AllowSource(netip.MustParseAddr("2001:db8::ffff:ffff:ffff:ffff%test")); ok {
		t.Fatal("host bits or zone bypassed prefix limit")
	}
	if _, ok := l.AllowSource(netip.MustParseAddr("2001:db8:0:1::1")); !ok {
		t.Fatal("different prefix refused")
	}
	if _, ok := l.AllowSource(netip.Addr{}); ok {
		t.Fatal("invalid source accepted")
	}
}

func TestSprayPreservesTrackedAccounts(t *testing.T) {
	const spray = 20000
	now := time.Time{}
	l := testLimiter(t, func() time.Time { return now })
	for range attemptLimit {
		if _, ok := l.AllowAccount("owner"); !ok {
			t.Fatal("could not fill tracked account")
		}
	}
	for i := range spray {
		_, ok := l.AllowAccount("synthetic" + strconv.Itoa(i))
		if ok != (i < maxEntries-1+attemptLimit) {
			t.Fatal("unexpected overflow budget")
		}
		if _, ok := l.AllowAccount("owner"); ok {
			t.Fatal("spray evicted tracked account")
		}
	}
	if len(l.state.accounts.entries) != maxEntries || l.state.accounts.order.Len() != maxEntries {
		t.Fatal("account tracking exceeded its bounds or lost entries")
	}
	if _, ok := l.AllowSource(netip.MustParseAddr("192.0.2.1")); !ok {
		t.Fatal("account spray exhausted source budget")
	}
	now = now.Add(window / 2)
	for range attemptLimit - 1 {
		if _, ok := l.AllowAccount("synthetic0"); !ok {
			t.Fatal("overflow blocked existing account")
		}
	}
	now = now.Add(window / 2)
	for range attemptLimit {
		if _, ok := l.AllowAccount("fresh"); !ok {
			t.Fatal("idle entries not reclaimed")
		}
	}
	if _, ok := l.AllowAccount("another"); !ok {
		t.Fatal("new accounts still share overflow")
	}
	if _, ok := l.AllowAccount("synthetic0"); !ok {
		t.Fatal("oldest attempt did not expire")
	}
	if _, ok := l.AllowAccount("synthetic0"); ok {
		t.Fatal("pruning removed a partially full window")
	}
}

func TestOverflowAttemptsSurvivePruning(t *testing.T) {
	now := time.Time{}
	l := testLimiter(t, func() time.Time { return now })
	addr := netip.MustParseAddr("192.0.2.1")
	for range maxEntries {
		if _, ok := l.AllowSource(addr); !ok {
			t.Fatal("source table filled early")
		}
		addr = addr.Next()
	}
	now = now.Add(window / 2)
	for range attemptLimit {
		if _, ok := l.AllowSource(addr); !ok {
			t.Fatal("overflow refused early")
		}
	}
	if _, ok := l.AllowSource(addr.Next()); ok {
		t.Fatal("new sources did not share overflow")
	}
	now = now.Add(window / 2)
	if _, ok := l.AllowSource(addr.Next()); !ok {
		t.Fatal("idle sources not reclaimed")
	}
	if wait, ok := l.AllowSource(addr); ok || wait != window/2 {
		t.Fatal("leaving overflow reset the source budget")
	}
	now = now.Add(window / 2)
	if _, ok := l.AllowSource(addr); !ok {
		t.Fatal("overflow attempts did not expire")
	}
}

func TestConcurrentUse(t *testing.T) {
	const workers = 64
	l := testLimiter(t, func() time.Time { return time.Time{} })
	addr := netip.MustParseAddr("192.0.2.1")
	var accounts, sources atomic.Int32
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			if _, ok := l.AllowAccount("owner"); ok {
				accounts.Add(1)
			}
			if _, ok := l.AllowSource(addr); ok {
				sources.Add(1)
			}
		})
	}
	wg.Wait()
	if accounts.Load() != attemptLimit || sources.Load() != attemptLimit {
		t.Fatal("concurrent callers did not share the limit")
	}
}

func TestAB21_LimiterRedaction(t *testing.T) {
	l := testLimiter(t, nil)
	if _, ok := l.AllowAccount("synthetic"); !ok {
		t.Fatal("initial attempt refused")
	}
	for _, v := range []any{l, *l} {
		for _, format := range []string{"%v", "%+v", "%#v", "%q", "%s", "%x", "%d"} {
			if fmt.Sprintf(format, v) != "[REDACTED]" {
				t.Fatal("limiter diagnostics not redacted")
			}
		}
	}
}
