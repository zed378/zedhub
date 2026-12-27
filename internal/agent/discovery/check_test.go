package discovery

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zed378/zedhub/internal/agent/stunclient"
	"github.com/zed378/zedhub/internal/agent/wg"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

func answerSent(t *testing.T, bind *fakeBind, sent sentDatagram, mapped netip.AddrPort) {
	t.Helper()
	bind.ch <- wg.STUNPacket{
		From: sent.dst,
		Data: makeResponse(t, sent.data, mapped),
	}
}

func TestCheckNotRunning(t *testing.T) {
	svc := New(Config{
		Bind:       func() STUNBind { return newFakeBind(51820) },
		Interfaces: &fakeInterfaces{},
		Clock:      newFakeClock(),
	})
	if _, err := svc.Check(context.Background()); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("Check before Run = %v, want ErrNotRunning", err)
	}
}

func TestCheckRunEndingWhileWaiting(t *testing.T) {
	before := runtime.NumGoroutine()
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		bind := newFakeBind(51820)
		reader := &fakeRelayMapReader{
			rm: &controlv1.RelayMap{
				Revision: 1,
				Relays:   []*controlv1.RelayEntry{relay("r1", 3478, "198.51.100.1")},
			},
		}
		svc := New(Config{
			Bind:       func() STUNBind { return bind },
			RelayMaps:  reader,
			Interfaces: &fakeInterfaces{},
			Clock:      clk,
		})

		runCtx, runCancel := context.WithCancel(context.Background())
		runDone := make(chan error, 1)
		go func() { runDone <- svc.Run(runCtx) }()
		synctest.Wait()

		checkDone := make(chan error, 1)
		go func() {
			_, err := svc.Check(context.Background())
			checkDone <- err
		}()
		synctest.Wait()

		runCancel()
		if err := <-runDone; !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v, want context.Canceled", err)
		}
		if err := <-checkDone; !errors.Is(err, ErrNotRunning) {
			t.Fatalf("Check = %v, want ErrNotRunning", err)
		}
	})
	requireNoNewGoroutines(t, before)
}

func TestCheckCancelledContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		bind := newFakeBind(51820)
		reader := &fakeRelayMapReader{
			rm: &controlv1.RelayMap{
				Revision: 1,
				Relays:   []*controlv1.RelayEntry{relay("r1", 3478, "198.51.100.1")},
			},
		}
		svc := New(Config{
			Bind:       func() STUNBind { return bind },
			RelayMaps:  reader,
			Interfaces: &fakeInterfaces{},
			Clock:      clk,
		})

		runCtx, runCancel := context.WithCancel(context.Background())
		runDone := make(chan error, 1)
		go func() { runDone <- svc.Run(runCtx) }()
		defer func() {
			runCancel()
			if err := <-runDone; err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("Run: %v", err)
			}
		}()
		synctest.Wait()

		// Pre-cancelled context returns ctx.Err() immediately.
		preCtx, preCancel := context.WithCancel(context.Background())
		preCancel()
		if _, err := svc.Check(preCtx); !errors.Is(err, context.Canceled) {
			t.Fatalf("pre-cancelled Check = %v, want context.Canceled", err)
		}

		// Context cancelled while waiting returns ctx.Err() and leaves no waiter behind.
		ctx, cancel := context.WithCancel(context.Background())
		checkDone := make(chan error, 1)
		go func() {
			_, err := svc.Check(ctx)
			checkDone <- err
		}()
		synctest.Wait()
		cancel()
		if err := <-checkDone; !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled Check = %v, want context.Canceled", err)
		}
	})
}

func TestCheckNoRelayMapReturnsImmediately(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		bind := newFakeBind(51820)
		reader := &fakeRelayMapReader{}
		svc := New(Config{
			Bind:       func() STUNBind { return bind },
			RelayMaps:  reader,
			Interfaces: &fakeInterfaces{},
			Clock:      clk,
		})

		runCtx, runCancel := context.WithCancel(context.Background())
		runDone := make(chan error, 1)
		go func() { runDone <- svc.Run(runCtx) }()
		defer func() {
			runCancel()
			if err := <-runDone; err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("Run: %v", err)
			}
		}()
		synctest.Wait()

		rep, err := svc.Check(context.Background())
		if err != nil {
			t.Fatalf("Check = %v, want nil", err)
		}
		if len(rep.Relays) != 0 {
			t.Fatalf("Relays len = %d, want 0", len(rep.Relays))
		}
		if rep.IPv4.Mapping != stunclient.MappingIndeterminate || rep.IPv6.Mapping != stunclient.MappingIndeterminate {
			t.Fatalf("mappings = (%s, %s), want indeterminate", rep.IPv4.Mapping, rep.IPv6.Mapping)
		}
		if rep.IPv4.Address.IsValid() || rep.IPv6.Address.IsValid() {
			t.Fatal("expected invalid addresses with no relay map")
		}
		if len(bind.Sent()) != 0 {
			t.Fatalf("sent %d packets with no relay map", len(bind.Sent()))
		}
	})
}

func TestCheckDoesNotReuseRunningRoundAndStartsNewOne(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		bind := newFakeBind(51820)
		reader := &fakeRelayMapReader{
			rm: &controlv1.RelayMap{
				Revision: 1,
				Relays:   []*controlv1.RelayEntry{relay("r1", 3478, "198.51.100.1")},
			},
		}
		svc := New(Config{
			Bind:       func() STUNBind { return bind },
			RelayMaps:  reader,
			Interfaces: &fakeInterfaces{},
			Clock:      clk,
		})

		runCtx, runCancel := context.WithCancel(context.Background())
		runDone := make(chan error, 1)
		go func() { runDone <- svc.Run(runCtx) }()
		defer func() {
			runCancel()
			if err := <-runDone; err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("Run: %v", err)
			}
		}()
		synctest.Wait()

		// Round 1 is already running at t=0.
		round1 := bind.Sent()
		if len(round1) != 1 {
			t.Fatalf("round 1 sent = %d, want 1", len(round1))
		}

		clk.Advance(100 * time.Millisecond)
		synctest.Wait()

		type checkResult struct {
			rep Report
			err error
		}
		resCh := make(chan checkResult, 1)
		go func() {
			rep, err := svc.Check(context.Background())
			resCh <- checkResult{rep, err}
		}()
		synctest.Wait()

		// Round 1 answers after Check was called, but it started BEFORE Check.
		// Check must NOT return round 1's result.
		answerSent(t, bind, round1[0], mustAP("203.0.113.1:40001"))
		synctest.Wait()
		select {
		case res := <-resCh:
			t.Fatalf("Check reused already-running round 1: err=%v, v4=%v", res.err, res.rep.IPv4)
		default:
		}

		// Must respect MinTriggerInterval before starting round 2.
		clk.Advance(stunclient.MinTriggerInterval - 100*time.Millisecond - time.Millisecond)
		synctest.Wait()
		if got := len(bind.Sent()); got != 1 {
			t.Fatalf("round 2 started early: sent=%d", got)
		}

		clk.Advance(time.Millisecond)
		synctest.Wait()
		all := bind.Sent()
		if len(all) != 2 {
			t.Fatalf("round 2 did not start at MinTriggerInterval: sent=%d", len(all))
		}

		clk.Advance(17 * time.Millisecond)
		synctest.Wait()
		wantAddr := mustAP("203.0.113.2:40002")
		answerSent(t, bind, all[1], wantAddr)
		synctest.Wait()

		res := <-resCh
		if res.err != nil {
			t.Fatalf("Check = %v, want nil", res.err)
		}
		if res.rep.IPv4.Address != wantAddr {
			t.Fatalf("IPv4.Address = %v, want %v", res.rep.IPv4.Address, wantAddr)
		}
		if len(res.rep.Relays) != 1 || res.rep.Relays[0].RelayID != "r1" || !res.rep.Relays[0].Answered || res.rep.Relays[0].RTT != 17*time.Millisecond {
			t.Fatalf("Relays = %+v", res.rep.Relays)
		}
	})
}

func TestCheckConcurrent100RespectsMinTriggerInterval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		bind := newFakeBind(51820)
		reader := &fakeRelayMapReader{
			rm: &controlv1.RelayMap{
				Revision: 1,
				Relays:   []*controlv1.RelayEntry{relay("r1", 3478, "198.51.100.1")},
			},
		}
		svc := New(Config{
			Bind:       func() STUNBind { return bind },
			RelayMaps:  reader,
			Interfaces: &fakeInterfaces{},
			Clock:      clk,
		})

		runCtx, runCancel := context.WithCancel(context.Background())
		runDone := make(chan error, 1)
		go func() { runDone <- svc.Run(runCtx) }()
		defer func() {
			runCancel()
			if err := <-runDone; err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("Run: %v", err)
			}
		}()
		synctest.Wait()

		// Finish initial round 1.
		answerSent(t, bind, bind.Sent()[0], mustAP("203.0.113.1:40001"))
		synctest.Wait()
		bind.ClearSent()

		// 100 concurrent callers arrive within MinTriggerInterval.
		const callers = 100
		var wgCall sync.WaitGroup
		var errs atomic.Int32
		var matched atomic.Int32
		wantAddr := mustAP("203.0.113.55:45555")
		for range callers {
			wgCall.Add(1)
			go func() {
				defer wgCall.Done()
				rep, err := svc.Check(context.Background())
				if err != nil {
					errs.Add(1)
					return
				}
				if rep.IPv4.Address == wantAddr && len(rep.Relays) == 1 && rep.Relays[0].Answered && rep.Relays[0].RTT == 12*time.Millisecond {
					matched.Add(1)
				}
			}()
		}
		synctest.Wait()

		if len(bind.Sent()) != 0 {
			t.Fatalf("round started before MinTriggerInterval: sent=%d", len(bind.Sent()))
		}

		clk.Advance(stunclient.MinTriggerInterval)
		synctest.Wait()

		sent := bind.Sent()
		if len(sent) != 1 {
			t.Fatalf("100 concurrent callers sent %d packets, want 1", len(sent))
		}

		clk.Advance(12 * time.Millisecond)
		synctest.Wait()
		answerSent(t, bind, sent[0], wantAddr)
		synctest.Wait()
		wgCall.Wait()

		if errs.Load() != 0 {
			t.Fatalf("errors = %d, want 0", errs.Load())
		}
		if matched.Load() != callers {
			t.Fatalf("matched = %d, want %d", matched.Load(), callers)
		}
	})
}

func TestCheckNoAnswersAndSendErrorsAreResults(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		bind := newFakeBind(51820)
		bind.sendErr = errors.New("synthetic send failure")
		reader := &fakeRelayMapReader{
			rm: &controlv1.RelayMap{
				Revision: 1,
				Relays: []*controlv1.RelayEntry{
					relay("r2", 3478, "198.51.100.2"),
					relay("r1", 3478, "198.51.100.1"),
				},
			},
		}
		svc := New(Config{
			Bind:       func() STUNBind { return bind },
			RelayMaps:  reader,
			Interfaces: &fakeInterfaces{},
			Clock:      clk,
		})

		runCtx, runCancel := context.WithCancel(context.Background())
		runDone := make(chan error, 1)
		go func() { runDone <- svc.Run(runCtx) }()
		defer func() {
			runCancel()
			if err := <-runDone; err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("Run: %v", err)
			}
		}()
		synctest.Wait()

		clk.Advance(stunclient.MinTriggerInterval)
		synctest.Wait()

		type checkResult struct {
			rep Report
			err error
		}
		resCh := make(chan checkResult, 1)
		go func() {
			rep, err := svc.Check(context.Background())
			resCh <- checkResult{rep, err}
		}()
		synctest.Wait()

		for _, step := range []time.Duration{
			250 * time.Millisecond,
			500 * time.Millisecond,
			1000 * time.Millisecond,
			2000 * time.Millisecond,
		} {
			clk.Advance(step)
			synctest.Wait()
		}

		res := <-resCh
		if res.err != nil {
			t.Fatalf("Check = %v, want nil on send error/timeout", res.err)
		}
		if res.rep.IPv4.Mapping != stunclient.MappingIndeterminate || res.rep.IPv4.Address.IsValid() {
			t.Fatalf("IPv4 = (%s, %v), want indeterminate/invalid", res.rep.IPv4.Mapping, res.rep.IPv4.Address)
		}
		wantRelays := []RelayReport{
			{RelayID: "r1", Answered: false, RTT: 0},
			{RelayID: "r2", Answered: false, RTT: 0},
		}
		if !slices.Equal(res.rep.Relays, wantRelays) {
			t.Fatalf("Relays = %+v, want %+v", res.rep.Relays, wantRelays)
		}
	})
}

func TestCheckRetransmissionHasNoTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		bind := newFakeBind(51820)
		reader := &fakeRelayMapReader{
			rm: &controlv1.RelayMap{
				Revision: 1,
				Relays:   []*controlv1.RelayEntry{relay("r1", 3478, "198.51.100.1")},
			},
		}
		svc := New(Config{
			Bind:       func() STUNBind { return bind },
			RelayMaps:  reader,
			Interfaces: &fakeInterfaces{},
			Clock:      clk,
		})

		runCtx, runCancel := context.WithCancel(context.Background())
		runDone := make(chan error, 1)
		go func() { runDone <- svc.Run(runCtx) }()
		defer func() {
			runCancel()
			if err := <-runDone; err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("Run: %v", err)
			}
		}()
		synctest.Wait()

		answerSent(t, bind, bind.Sent()[0], mustAP("203.0.113.1:40001"))
		synctest.Wait()
		clk.Advance(stunclient.MinTriggerInterval)
		synctest.Wait()
		bind.ClearSent()

		type checkResult struct {
			rep Report
			err error
		}
		resCh := make(chan checkResult, 1)
		go func() {
			rep, err := svc.Check(context.Background())
			resCh <- checkResult{rep, err}
		}()
		synctest.Wait()

		// Advance past retry #2 so Karn's rule discards RTT.
		clk.Advance(250 * time.Millisecond)
		synctest.Wait()
		sent := bind.Sent()
		if len(sent) != 2 {
			t.Fatalf("sent = %d, want 2", len(sent))
		}
		clk.Advance(10 * time.Millisecond)
		synctest.Wait()
		wantAddr := mustAP("203.0.113.8:40008")
		answerSent(t, bind, sent[1], wantAddr)
		synctest.Wait()

		res := <-resCh
		if res.err != nil {
			t.Fatalf("Check = %v, want nil", res.err)
		}
		if res.rep.IPv4.Address != wantAddr {
			t.Fatalf("IPv4.Address = %v, want %v", res.rep.IPv4.Address, wantAddr)
		}
		if len(res.rep.Relays) != 1 || !res.rep.Relays[0].Answered || res.rep.Relays[0].RTT != 0 {
			t.Fatalf("Relays = %+v, want answered=true rtt=0", res.rep.Relays)
		}
	})
}

func TestCheckTwoRelaysOnOneAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		bind := newFakeBind(51820)
		reader := &fakeRelayMapReader{
			rm: &controlv1.RelayMap{
				Revision: 1,
				Relays: []*controlv1.RelayEntry{
					relay("r-beta", 3478, "198.51.100.1"),
					relay("r-alpha", 3478, "198.51.100.1"),
				},
			},
		}
		svc := New(Config{
			Bind:       func() STUNBind { return bind },
			RelayMaps:  reader,
			Interfaces: &fakeInterfaces{},
			Clock:      clk,
		})

		runCtx, runCancel := context.WithCancel(context.Background())
		runDone := make(chan error, 1)
		go func() { runDone <- svc.Run(runCtx) }()
		defer func() {
			runCancel()
			if err := <-runDone; err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("Run: %v", err)
			}
		}()
		synctest.Wait()

		answerSent(t, bind, bind.Sent()[0], mustAP("203.0.113.1:40001"))
		synctest.Wait()
		clk.Advance(stunclient.MinTriggerInterval)
		synctest.Wait()
		bind.ClearSent()

		type checkResult struct {
			rep Report
			err error
		}
		resCh := make(chan checkResult, 1)
		go func() {
			rep, err := svc.Check(context.Background())
			resCh <- checkResult{rep, err}
		}()
		synctest.Wait()

		sent := bind.Sent()
		if len(sent) != 1 {
			t.Fatalf("shared address should send 1 request, got %d", len(sent))
		}
		clk.Advance(9 * time.Millisecond)
		synctest.Wait()
		answerSent(t, bind, sent[0], mustAP("203.0.113.9:40009"))
		synctest.Wait()

		res := <-resCh
		if res.err != nil {
			t.Fatalf("Check = %v, want nil", res.err)
		}
		want := []RelayReport{
			{RelayID: "r-alpha", Answered: true, RTT: 9 * time.Millisecond},
			{RelayID: "r-beta", Answered: true, RTT: 9 * time.Millisecond},
		}
		if !slices.Equal(res.rep.Relays, want) {
			t.Fatalf("Relays = %+v, want %+v", res.rep.Relays, want)
		}
	})
}

func TestCheckBothFamiliesAndAddressSelection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		bind := newFakeBind(51820)
		s4a := mustAP("198.51.100.1:3478")
		s4b := mustAP("198.51.100.2:3478")
		s6a := mustAP("[2001:db8:1::1]:3478")
		s6b := mustAP("[2001:db8:1::2]:3478")
		reader := &fakeRelayMapReader{
			rm: &controlv1.RelayMap{
				Revision: 1,
				Relays: []*controlv1.RelayEntry{
					relay("r1", 3478, "198.51.100.1", "2001:db8:1::1"),
					relay("r2", 3478, "198.51.100.2", "2001:db8:1::2"),
				},
			},
		}
		svc := New(Config{
			Bind:       func() STUNBind { return bind },
			RelayMaps:  reader,
			Interfaces: &fakeInterfaces{},
			Clock:      clk,
		})

		runCtx, runCancel := context.WithCancel(context.Background())
		runDone := make(chan error, 1)
		go func() { runDone <- svc.Run(runCtx) }()
		defer func() {
			runCancel()
			if err := <-runDone; err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("Run: %v", err)
			}
		}()
		synctest.Wait()

		// Complete round 1.
		for _, sd := range bind.Sent() {
			if sd.dst.Addr().Is4() {
				answerSent(t, bind, sd, mustAP("203.0.113.1:40001"))
			} else {
				answerSent(t, bind, sd, mustAP("[2001:db8:2::1]:40001"))
			}
		}
		synctest.Wait()
		clk.Advance(stunclient.MinTriggerInterval)
		synctest.Wait()
		bind.ClearSent()

		type checkResult struct {
			rep Report
			err error
		}
		resCh := make(chan checkResult, 1)
		go func() {
			rep, err := svc.Check(context.Background())
			resCh <- checkResult{rep, err}
		}()
		synctest.Wait()

		byDst := make(map[netip.AddrPort]sentDatagram)
		for _, sd := range bind.Sent() {
			byDst[sd.dst] = sd
		}

		// IPv4: s4b is faster (5ms) with a numerically larger address -> must win.
		// IPv4 mapping: same IP, different port -> port-dependent.
		clk.Advance(5 * time.Millisecond)
		synctest.Wait()
		answerSent(t, bind, byDst[s4b], mustAP("203.0.113.10:40002"))
		synctest.Wait()

		clk.Advance(15 * time.Millisecond)
		synctest.Wait()
		answerSent(t, bind, byDst[s4a], mustAP("203.0.113.10:40001"))
		synctest.Wait()

		// IPv6: both retransmitted (unmeasured) -> smallest address must win.
		// IPv6 mapping: different IP -> address-dependent.
		clk.Advance(230 * time.Millisecond)
		synctest.Wait()
		answerSent(t, bind, byDst[s6a], mustAP("[2001:db8:2::9]:40001"))
		answerSent(t, bind, byDst[s6b], mustAP("[2001:db8:2::2]:40001"))
		synctest.Wait()

		res := <-resCh
		if res.err != nil {
			t.Fatalf("Check = %v, want nil", res.err)
		}
		if res.rep.IPv4.Mapping != stunclient.MappingPortDependent || res.rep.IPv4.Address != mustAP("203.0.113.10:40002") {
			t.Fatalf("IPv4 = %s %v", res.rep.IPv4.Mapping, res.rep.IPv4.Address)
		}
		if res.rep.IPv6.Mapping != stunclient.MappingAddressDependent || res.rep.IPv6.Address != mustAP("[2001:db8:2::2]:40001") {
			t.Fatalf("IPv6 = %s %v", res.rep.IPv6.Mapping, res.rep.IPv6.Address)
		}
		wantRelays := []RelayReport{
			{RelayID: "r1", Answered: true, RTT: 20 * time.Millisecond},
			{RelayID: "r2", Answered: true, RTT: 5 * time.Millisecond},
		}
		if !slices.Equal(res.rep.Relays, wantRelays) {
			t.Fatalf("Relays = %+v, want %+v", res.rep.Relays, wantRelays)
		}
	})
}

func TestCheckReportRedaction(t *testing.T) {
	rep := Report{
		IPv4: FamilyReport{Mapping: stunclient.MappingEndpointIndependent, Address: mustAP("198.51.100.7:41641")},
		IPv6: FamilyReport{Mapping: stunclient.MappingPortDependent, Address: mustAP("[2001:db8::7]:41642")},
		Relays: []RelayReport{
			{RelayID: "relay-secret-id-1", Answered: true, RTT: 12 * time.Millisecond},
		},
	}

	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info("check",
		slog.Any("report", rep),
		slog.Any("v4", rep.IPv4),
		slog.Any("relay", rep.Relays[0]),
	)

	rendered := strings.Join([]string{
		rep.String(),
		rep.GoString(),
		fmt.Sprintf("%v", rep),
		fmt.Sprintf("%+v", rep),
		fmt.Sprintf("%#v", rep),
		fmt.Sprintf("%s!", rep),
		fmt.Sprintf("%+v", rep.IPv4),
		fmt.Sprintf("%+v", rep.Relays[0]),
		buf.String(),
	}, "\n")

	for _, forbidden := range []string{"198.51.100.7", "41641", "2001:db8::7", "41642", "relay-secret-id-1"} {
		if strings.Contains(rendered, forbidden) {
			t.Fatalf("Report formatting leaked %q:\n%s", forbidden, rendered)
		}
	}
}

func TestCheckRelayMapClearedBeforeRoundStarts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		bind := newFakeBind(51820)
		reader := &fakeRelayMapReader{
			rm: &controlv1.RelayMap{
				Revision: 1,
				Relays:   []*controlv1.RelayEntry{relay("r1", 3478, "198.51.100.1")},
			},
		}
		svc := New(Config{
			Bind:       func() STUNBind { return bind },
			RelayMaps:  reader,
			Interfaces: &fakeInterfaces{},
			Clock:      clk,
		})

		runCtx, runCancel := context.WithCancel(context.Background())
		runDone := make(chan error, 1)
		go func() { runDone <- svc.Run(runCtx) }()
		defer func() {
			runCancel()
			if err := <-runDone; err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("Run: %v", err)
			}
		}()
		synctest.Wait()

		type checkResult struct {
			rep Report
			err error
		}
		resCh := make(chan checkResult, 1)
		go func() {
			rep, err := svc.Check(context.Background())
			resCh <- checkResult{rep, err}
		}()
		synctest.Wait()

		// Clear the relay map before MinTriggerInterval allows round 2 to start.
		reader.Set(nil)
		clk.Advance(stunclient.MinTriggerInterval)
		synctest.Wait()

		res := <-resCh
		if res.err != nil {
			t.Fatalf("Check = %v, want nil", res.err)
		}
		if len(res.rep.Relays) != 0 || res.rep.IPv4.Mapping != stunclient.MappingIndeterminate || res.rep.IPv6.Mapping != stunclient.MappingIndeterminate {
			t.Fatalf("expected empty indeterminate report, got v4=%s v6=%s relays=%d", res.rep.IPv4.Mapping, res.rep.IPv6.Mapping, len(res.rep.Relays))
		}
	})
}

func TestCheckRelayExcludedByMaxServersCap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		bind := newFakeBind(51820)
		entries := make([]*controlv1.RelayEntry, 0, stunclient.MaxServers+2)
		for i := range stunclient.MaxServers + 2 {
			id := fmt.Sprintf("r%02d", i+1)
			ip := fmt.Sprintf("198.51.100.%d", i+1)
			entries = append(entries, relay(id, 3478, ip))
		}
		reader := &fakeRelayMapReader{
			rm: &controlv1.RelayMap{Revision: 1, Relays: entries},
		}
		svc := New(Config{
			Bind:       func() STUNBind { return bind },
			RelayMaps:  reader,
			Interfaces: &fakeInterfaces{},
			Clock:      clk,
		})

		runCtx, runCancel := context.WithCancel(context.Background())
		runDone := make(chan error, 1)
		go func() { runDone <- svc.Run(runCtx) }()
		defer func() {
			runCancel()
			if err := <-runDone; err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("Run: %v", err)
			}
		}()
		synctest.Wait()

		for _, sd := range bind.Sent() {
			answerSent(t, bind, sd, mustAP("203.0.113.1:40001"))
		}
		synctest.Wait()
		clk.Advance(stunclient.MinTriggerInterval)
		synctest.Wait()
		bind.ClearSent()

		type checkResult struct {
			rep Report
			err error
		}
		resCh := make(chan checkResult, 1)
		go func() {
			rep, err := svc.Check(context.Background())
			resCh <- checkResult{rep, err}
		}()
		synctest.Wait()

		for _, sd := range bind.Sent() {
			answerSent(t, bind, sd, mustAP("203.0.113.1:40001"))
		}
		synctest.Wait()

		res := <-resCh
		if res.err != nil {
			t.Fatalf("Check = %v, want nil", res.err)
		}
		if len(res.rep.Relays) != stunclient.MaxServers {
			t.Fatalf("Relays len = %d, want %d", len(res.rep.Relays), stunclient.MaxServers)
		}
		for _, rr := range res.rep.Relays {
			if rr.RelayID == "r09" || rr.RelayID == "r10" {
				t.Fatalf("capped-out relay %s appeared in Relays", rr.RelayID)
			}
		}
	})
}

func TestCheckZeroMeasuredRTTPreservedAndPreferredOverSlower(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		bind := newFakeBind(51820)
		s1 := mustAP("198.51.100.1:3478")
		s2 := mustAP("198.51.100.2:3478")
		reader := &fakeRelayMapReader{
			rm: &controlv1.RelayMap{
				Revision: 1,
				Relays: []*controlv1.RelayEntry{
					relay("r1", 3478, "198.51.100.1", "198.51.100.2"),
				},
			},
		}
		svc := New(Config{
			Bind:       func() STUNBind { return bind },
			RelayMaps:  reader,
			Interfaces: &fakeInterfaces{},
			Clock:      clk,
		})

		runCtx, runCancel := context.WithCancel(context.Background())
		runDone := make(chan error, 1)
		go func() { runDone <- svc.Run(runCtx) }()
		defer func() {
			runCancel()
			if err := <-runDone; err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("Run: %v", err)
			}
		}()
		synctest.Wait()

		for _, sd := range bind.Sent() {
			answerSent(t, bind, sd, mustAP("203.0.113.1:40001"))
		}
		synctest.Wait()
		clk.Advance(stunclient.MinTriggerInterval)
		synctest.Wait()
		bind.ClearSent()

		type checkResult struct {
			rep Report
			err error
		}
		resCh := make(chan checkResult, 1)
		go func() {
			rep, err := svc.Check(context.Background())
			resCh <- checkResult{rep, err}
		}()
		synctest.Wait()

		byDst := make(map[netip.AddrPort]sentDatagram)
		for _, sd := range bind.Sent() {
			byDst[sd.dst] = sd
		}
		// s1 answers at 0ms (same fake clock instant), s2 answers at 15ms.
		answerSent(t, bind, byDst[s1], mustAP("203.0.113.99:40099"))
		synctest.Wait()
		clk.Advance(15 * time.Millisecond)
		synctest.Wait()
		answerSent(t, bind, byDst[s2], mustAP("203.0.113.1:40001"))
		synctest.Wait()

		res := <-resCh
		if res.err != nil {
			t.Fatalf("Check = %v, want nil", res.err)
		}
		if res.rep.IPv4.Address != mustAP("203.0.113.99:40099") {
			t.Fatalf("0ms answer should win, got %v", res.rep.IPv4.Address)
		}
		if len(res.rep.Relays) != 1 || !res.rep.Relays[0].Answered || res.rep.Relays[0].RTT != 0 {
			t.Fatalf("expected RTT 0 for relay with 0ms and 15ms targets, got %+v", res.rep.Relays)
		}
	})
}
