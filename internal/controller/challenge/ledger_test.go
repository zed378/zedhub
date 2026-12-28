package challenge

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

type fakeMonotonicClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeMonotonicClock() *fakeMonotonicClock {
	return &fakeMonotonicClock{now: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeMonotonicClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeMonotonicClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

const (
	testNetUUID  = "11111111-1111-4111-8111-111111111111"
	testNodeUUID = "22222222-2222-4222-8222-222222222222"
)

func testEd25519Key(t *testing.T) ([controlproto.Ed25519PublicKeySize]byte, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var out [controlproto.Ed25519PublicKeySize]byte
	copy(out[:], pub)
	return out, priv
}

func TestLedger_BootEpochAndEntropy(t *testing.T) {
	l1, err := NewLedger(LedgerConfig{ControllerID: "ctrl.test"})
	if err != nil {
		t.Fatalf("NewLedger 1: %v", err)
	}
	l2, err := NewLedger(LedgerConfig{ControllerID: "ctrl.test"})
	if err != nil {
		t.Fatalf("NewLedger 2: %v", err)
	}
	if l1.BootEpoch() == ([controlproto.BootEpochSize]byte{}) {
		t.Fatal("boot_epoch is all zero")
	}
	if l1.BootEpoch() == l2.BootEpoch() {
		t.Fatal("two ledgers produced identical boot_epoch")
	}

	pub, _ := testEd25519Key(t)
	c1, err := l1.Issue(IssueInput{
		StreamID:        1,
		MachinePubKey:   pub,
		Operation:       controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
		NetworkID:       testNetUUID,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
	})
	if err != nil {
		t.Fatalf("Issue 1: %v", err)
	}
	c2, err := l1.Issue(IssueInput{
		StreamID:        2,
		MachinePubKey:   pub,
		Operation:       controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
		NetworkID:       testNetUUID,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
	})
	if err != nil {
		t.Fatalf("Issue 2: %v", err)
	}
	if bytes.Equal(c1.Nonce[:], c2.Nonce[:]) || bytes.Equal(c1.AttemptID[:], c2.AttemptID[:]) {
		t.Fatal("distinct challenges reused nonce or attempt_id")
	}
}

func TestLedger_ExpiryAtBoundary(t *testing.T) {
	clk := newFakeMonotonicClock()
	l, err := NewLedger(LedgerConfig{
		ControllerID: "ctrl.test",
		AttemptTTL:   DefaultAttemptTTL,
		Now:          clk.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := testEd25519Key(t)

	// Just before 60s (< 60s) succeeds.
	ch1, err := l.Issue(IssueInput{
		StreamID:        1,
		MachinePubKey:   pub,
		Operation:       controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
		NetworkID:       testNetUUID,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
	})
	if err != nil {
		t.Fatal(err)
	}
	clk.Advance(DefaultAttemptTTL - time.Millisecond)
	if _, err := l.Claim(1, ch1.AttemptID); err != nil {
		t.Fatalf("Claim before deadline failed: %v", err)
	}

	// Exactly at 60s boundary fails.
	ch2, err := l.Issue(IssueInput{
		StreamID:        2,
		MachinePubKey:   pub,
		Operation:       controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
		NetworkID:       testNetUUID,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
	})
	if err != nil {
		t.Fatal(err)
	}
	clk.Advance(DefaultAttemptTTL)
	if _, err := l.Claim(2, ch2.AttemptID); !errors.Is(err, ErrChallengeExpired) {
		t.Fatalf("Claim at exact boundary err = %v, want ErrChallengeExpired", err)
	}
}

func TestLedger_AtomicSingleClaimAndConcurrentRace(t *testing.T) {
	clk := newFakeMonotonicClock()
	l, err := NewLedger(LedgerConfig{ControllerID: "ctrl.test", Now: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := testEd25519Key(t)
	ch, err := l.Issue(IssueInput{
		StreamID:        10,
		MachinePubKey:   pub,
		Operation:       controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
		NetworkID:       testNetUUID,
		NodeID:          testNodeUUID,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Foreign stream B cannot claim or consume stream 10's attempt.
	if _, err := l.Claim(99, ch.AttemptID); !errors.Is(err, ErrForeignStream) {
		t.Fatalf("foreign stream Claim err = %v, want ErrForeignStream", err)
	}

	// Concurrent race on stream 10: exactly 1 claim succeeds.
	const racers = 16
	results := make(chan error, racers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, claimErr := l.Claim(10, ch.AttemptID)
			results <- claimErr
		}()
	}
	close(start)
	wg.Wait()

	wins := 0
	for range racers {
		err := <-results
		switch {
		case err == nil:
			wins++
		case errors.Is(err, ErrChallengeReplay):
		default:
			t.Errorf("losing concurrent Claim = %v, want ErrChallengeReplay", err)
		}
	}
	if wins != 1 {
		t.Fatalf("concurrent Claim wins = %d, want 1", wins)
	}
	if _, err := l.Claim(10, ch.AttemptID); !errors.Is(err, ErrChallengeReplay) {
		t.Fatalf("replay Claim err = %v, want ErrChallengeReplay", err)
	}
}

func TestLedger_CapacityCapsAndNoLiveEviction(t *testing.T) {
	clk := newFakeMonotonicClock()
	l, err := NewLedger(LedgerConfig{ControllerID: "ctrl.test", Now: clk.Now})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Per-machine cap (4), including retained consumed entries; no live eviction.
	pubA, _ := testEd25519Key(t)
	var aAttempts [MaxPerMachine][controlproto.AttemptIDSize]byte
	for i := 0; i < MaxPerMachine; i++ {
		ch, err := l.Issue(IssueInput{
			StreamID:        uint64(i + 1),
			MachinePubKey:   pubA,
			Operation:       controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
			NetworkID:       testNetUUID,
			SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
		})
		if err != nil {
			t.Fatalf("Issue machine A #%d: %v", i, err)
		}
		aAttempts[i] = ch.AttemptID
	}
	// Consume one of pubA's attempts: still counts toward cap 4 until deadline_mono.
	if _, err := l.Claim(1, aAttempts[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Issue(IssueInput{
		StreamID:        100,
		MachinePubKey:   pubA,
		Operation:       controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
		NetworkID:       testNetUUID,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
	}); !errors.Is(err, ErrLedgerExhausted) {
		t.Fatalf("5th per-machine attempt err = %v, want ErrLedgerExhausted", err)
	}
	// Live pending attempt #2 is NOT evicted and still succeeds.
	if _, err := l.Claim(2, aAttempts[1]); err != nil {
		t.Fatalf("pre-issued attempt #2 was evicted: %v", err)
	}

	// 2. Per-trusted-source cap (32).
	src1 := netip.MustParseAddr("198.51.100.50")
	for i := 0; i < MaxPerSource; i++ {
		pub, _ := testEd25519Key(t)
		if _, err := l.Issue(IssueInput{
			StreamID:        uint64(200 + i),
			MachinePubKey:   pub,
			Operation:       controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
			NetworkID:       testNetUUID,
			SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
			TrustedSource:   src1,
			HasSource:       true,
		}); err != nil {
			t.Fatalf("Issue src1 #%d: %v", i, err)
		}
	}
	pubExtra, _ := testEd25519Key(t)
	if _, err := l.Issue(IssueInput{
		StreamID:        999,
		MachinePubKey:   pubExtra,
		Operation:       controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
		NetworkID:       testNetUUID,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
		TrustedSource:   src1,
		HasSource:       true,
	}); !errors.Is(err, ErrLedgerExhausted) {
		t.Fatalf("33rd per-source attempt err = %v, want ErrLedgerExhausted", err)
	}

	// Untrusted source (HasSource: false) does not hit src1's per-source bucket.
	if _, err := l.Issue(IssueInput{
		StreamID:        1000,
		MachinePubKey:   pubExtra,
		Operation:       controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
		NetworkID:       testNetUUID,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
		HasSource:       false,
	}); err != nil {
		t.Fatalf("unattributed Issue failed: %v", err)
	}

	// 3. Global cap (4096) without live eviction, then expiry frees capacity.
	clk.Advance(DefaultAttemptTTL + time.Second)
	var firstLive [controlproto.AttemptIDSize]byte
	for i := 0; i < MaxGlobal; i++ {
		var pub [controlproto.Ed25519PublicKeySize]byte
		pub[0] = byte(i)
		pub[1] = byte(i >> 8)
		ch, err := l.Issue(IssueInput{
			StreamID:        uint64(2000 + i),
			MachinePubKey:   pub,
			Operation:       controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
			NetworkID:       testNetUUID,
			SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
		})
		if err != nil {
			t.Fatalf("Issue global #%d failed: %v", i, err)
		}
		if i == 0 {
			firstLive = ch.AttemptID
		}
	}
	pubOver, _ := testEd25519Key(t)
	if _, err := l.Issue(IssueInput{
		StreamID:        99999,
		MachinePubKey:   pubOver,
		Operation:       controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
		NetworkID:       testNetUUID,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
	}); !errors.Is(err, ErrLedgerExhausted) {
		t.Fatalf("4097th global attempt err = %v, want ErrLedgerExhausted", err)
	}
	// First live entry is still valid (not evicted).
	if _, err := l.Claim(2000, firstLive); err != nil {
		t.Fatalf("first live entry evicted at global cap: %v", err)
	}

	// Advance past TTL: expired entries sweep and new issuance succeeds.
	clk.Advance(DefaultAttemptTTL + time.Second)
	if _, err := l.Issue(IssueInput{
		StreamID:        100000,
		MachinePubKey:   pubOver,
		Operation:       controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
		NetworkID:       testNetUUID,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
	}); err != nil {
		t.Fatalf("Issue after expiry sweep failed: %v", err)
	}
	// ADR-040/060: expiry releases occupancy without losing admission counters.
	want := LedgerMetrics{
		ActiveEntries:      1,
		PendingEntries:     1,
		IssuedTotal:        MaxPerMachine + MaxPerSource + 1 + MaxGlobal + 1,
		ConsumedTotal:      3,
		RejectedGlobal:     1,
		RejectedPerMachine: 1,
		RejectedPerSource:  1,
		ExpiredSwept:       MaxPerMachine + MaxPerSource + 1 + MaxGlobal,
	}
	if got := l.Metrics(); got != want {
		t.Fatalf("metrics after capacity recovery = %+v, want %+v", got, want)
	}
}

// ADR-207: a device that asks again while it waits must keep one attempt free,
// or the controller refuses its first AUTHENTICATE after the approval.
func TestLedger_WaitingDeviceKeepsAnAttemptFree(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	l, err := NewLedger(LedgerConfig{ControllerID: "controller.test", Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	in := IssueInput{
		MachinePubKey:   [controlproto.Ed25519PublicKeySize]byte{1},
		Operation:       controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
		NetworkID:       "11111111-1111-4111-8111-111111111111",
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: controlproto.MaxSupportedProtocolMinor},
	}
	for i := range 20 {
		in.StreamID++
		if _, err := l.Issue(in); err != nil {
			t.Fatalf("poll %d: %v", i, err)
		}
		if used := l.perMachine[in.MachinePubKey]; used >= MaxPerMachine {
			t.Fatalf("poll %d left no attempt free: %d of %d", i, used, MaxPerMachine)
		}
		now = now.Add(controlproto.EnrollPollInterval)
	}
}
