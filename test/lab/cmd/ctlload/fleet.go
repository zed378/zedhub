package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/diag"
	"github.com/zed378/zedhub/internal/preauthkey"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	maxKeysFileBytes = 1 << 20
	clientOpIDBytes  = 16
)

var (
	errInvalidKeysFile  = errors.New("ctlload: invalid keys file")
	errEnrollExhausted  = errors.New("ctlload: enrollment retries exhausted")
	errFanoutTimeout    = errors.New("ctlload: connect wait timed out")
	errInvalidEnvelope  = errors.New("ctlload: invalid netmap envelope")
	errPermanentFailure = errors.New("ctlload: non-retryable enrollment failure")
)

// KeyEntry holds one network UUID, single-use pre-auth key, and optional local identity.
type KeyEntry struct {
	NetworkIdx int
	NetworkID  string
	Preauth    preauthkey.Key
	Identity   *keys.Identity
}

// String redacts network and pre-auth key material (AB-21).
func (KeyEntry) String() string { return diag.Redacted }

// GoString redacts network and pre-auth key material (AB-21).
func (KeyEntry) GoString() string { return diag.Redacted }

// Format redacts network and pre-auth key material for all fmt verbs (AB-21).
func (KeyEntry) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }

// LogValue redacts network and pre-auth key material in slog (AB-21).
func (KeyEntry) LogValue() slog.Value { return slog.StringValue(diag.Redacted) }

// ParseKeysFile parses "<network-uuid> <preauth-key>" lines without echoing values on error (AB-21).
func ParseKeysFile(r io.Reader, wantNetworks, wantPerNetwork int) ([]KeyEntry, error) {
	if r == nil || wantNetworks <= 0 || wantPerNetwork <= 0 {
		return nil, errInvalidKeysFile
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxKeysFileBytes+1))
	defer clear(raw)
	if err != nil || len(raw) > maxKeysFileBytes {
		return nil, errInvalidKeysFile
	}

	totalWant := wantNetworks * wantPerNetwork
	entries := make([]KeyEntry, 0, totalWant)
	netIndex := make(map[string]int, wantNetworks)
	netCounts := make(map[string]int, wantNetworks)

	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return nil, errInvalidKeysFile
		}
		if controlproto.ValidateCanonicalUUID(fields[0]) != nil {
			return nil, errInvalidKeysFile
		}
		key, err := preauthkey.Parse(fields[1])
		if err != nil {
			return nil, errInvalidKeysFile
		}
		idx, seen := netIndex[fields[0]]
		if !seen {
			if len(netIndex) >= wantNetworks {
				return nil, errInvalidKeysFile
			}
			idx = len(netIndex)
			netIndex[fields[0]] = idx
		}
		if netCounts[fields[0]] >= wantPerNetwork {
			return nil, errInvalidKeysFile
		}
		netCounts[fields[0]]++
		entries = append(entries, KeyEntry{
			NetworkIdx: idx,
			NetworkID:  fields[0],
			Preauth:    key,
		})
	}
	if scanner.Err() != nil || len(entries) != totalWant || len(netIndex) != wantNetworks {
		return nil, errInvalidKeysFile
	}
	return entries, nil
}

// RetryCounters tracks refusals and retry waits without exposing identifiers (AB-21).
type RetryCounters struct {
	Refusals atomic.Int64
	Retries  atomic.Int64
}

// BackoffConfig bounds full-jitter retry delays (ADR-046).
type BackoffConfig struct {
	Initial time.Duration
	Max     time.Duration
	Jitter  func(max time.Duration) time.Duration
}

// Delay computes a bounded full-jitter delay for attempt >= 0.
func (b BackoffConfig) Delay(attempt int) time.Duration {
	initial := b.Initial
	if initial <= 0 {
		initial = 100 * time.Millisecond
	}
	maxCap := b.Max
	if maxCap <= 0 {
		maxCap = 5 * time.Second
	}
	if maxCap < initial {
		maxCap = initial
	}
	if attempt < 0 {
		attempt = 0
	}
	shift := attempt
	if shift > 10 {
		shift = 10
	}
	capDur := initial << shift
	if capDur <= 0 || capDur > maxCap {
		capDur = maxCap
	}
	if b.Jitter != nil {
		d := b.Jitter(capDur)
		if d < 0 {
			return 0
		}
		if d > capDur {
			return capDur
		}
		return d
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(capDur)+1))
	if err != nil {
		return capDur
	}
	return time.Duration(n.Int64())
}

// IsRetryableEnrollError identifies controller rate-limit, capacity, or busy rejections
// (ADR-046, ADR-060) without matching raw error strings.
func IsRetryableEnrollError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || status.Code(err) == codes.Canceled {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	switch status.Code(err) {
	case codes.ResourceExhausted, codes.Unavailable, codes.DeadlineExceeded, codes.Aborted:
		return true
	case codes.Unauthenticated, codes.PermissionDenied, codes.InvalidArgument, codes.FailedPrecondition, codes.AlreadyExists:
		return false
	}
	switch control.AttemptCategory(err) {
	case "dial_failed", "stream_closed":
		return true
	case "tls_error", "auth_failed", "version_refused", "canceled":
		return false
	}
	// The listener closes a connection above the ADR-060 limits before TLS, and the
	// client reports that without a code. maxEnrollAttempts bounds the retries.
	return true
}

// EnrollWithRetry retries enrollment on ADR-060/ADR-046 rejections using the
// caller's stable ADR-032 ClientOpID closure.
func EnrollWithRetry(
	ctx context.Context,
	enrollFn func(context.Context) (*controlv1.SelfNode, error),
	counters *RetryCounters,
	backoff BackoffConfig,
	waitFn func(context.Context, time.Duration) error,
	maxAttempts int,
) (*controlv1.SelfNode, error) {
	if maxAttempts <= 0 {
		maxAttempts = 1
	}
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		self, err := enrollFn(ctx)
		if err == nil {
			return self, nil
		}
		if counters != nil {
			counters.Refusals.Add(1)
		}
		if !IsRetryableEnrollError(err) {
			return nil, fmt.Errorf("%w (%s)", errPermanentFailure, control.AttemptCategory(err))
		}
		if attempt+1 >= maxAttempts {
			break
		}
		if counters != nil {
			counters.Retries.Add(1)
		}
		delay := backoff.Delay(attempt)
		if err := waitFn(ctx, delay); err != nil {
			return nil, err
		}
	}
	return nil, errEnrollExhausted
}

// NetmapObservation is a secret-free snapshot of one node's stream counters.
type NetmapObservation struct {
	HistoryEpoch     uint64
	Seq              uint64
	PolicyRevision   uint64
	RelayMapRevision uint64
	TargetRelayRev   uint64
	TargetRelayAt    time.Time
	MinEpochBase     uint64
	ReconnectAt      time.Time
	FirstSnapshotAt  time.Time
}

// NetmapTracker implements control.NetmapHandler and records monotonic arrival
// timestamps for fan-out and reconnect measurements without storing peer data.
type NetmapTracker struct {
	now      func() time.Time
	onUpdate func()

	mu              sync.Mutex
	historyEpoch    uint64
	seq             uint64
	policyRevision  uint64
	relayMapRev     uint64
	firstSnapshotAt time.Time
	targetRelayRev  uint64
	targetRelayAt   time.Time
	minEpochBase    uint64
	reconnectAt     time.Time
}

var _ control.NetmapHandler = (*NetmapTracker)(nil)

// NewNetmapTracker constructs a tracker that invokes onUpdate outside its lock.
func NewNetmapTracker(now func() time.Time, onUpdate func()) *NetmapTracker {
	if now == nil {
		now = time.Now
	}
	return &NetmapTracker{now: now, onUpdate: onUpdate}
}

// String redacts internal state (AB-21).
func (*NetmapTracker) String() string { return diag.Redacted }

// GoString redacts internal state (AB-21).
func (*NetmapTracker) GoString() string { return diag.Redacted }

// Format redacts internal state for all fmt verbs (AB-21).
func (*NetmapTracker) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }

// LogValue redacts internal state in slog (AB-21).
func (*NetmapTracker) LogValue() slog.Value { return slog.StringValue(diag.Redacted) }

// BuildSubscribeRequest advertises the node's latest observed epoch and sequence.
func (t *NetmapTracker) BuildSubscribeRequest(_ context.Context, ver controlproto.ProtocolVersion) (*controlv1.SubscribeNetmapRequest, error) {
	t.mu.Lock()
	epoch, seq := t.historyEpoch, t.seq
	t.mu.Unlock()
	return &controlv1.SubscribeNetmapRequest{
		ProtocolMajor:    ver.Major,
		ProtocolMinor:    ver.Minor,
		LastHistoryEpoch: epoch,
		LastSeq:          seq,
	}, nil
}

// HandleNetmap records envelope metadata and triggers any armed observation slot.
func (t *NetmapTracker) HandleNetmap(_ context.Context, env *controlv1.NetmapEnvelope) error {
	if env == nil {
		return errInvalidEnvelope
	}
	ts := t.now()
	t.mu.Lock()
	t.historyEpoch = env.GetHistoryEpoch()
	t.seq = env.GetSeq()
	t.policyRevision = env.GetPolicyRevision()

	isSnap := env.GetSnapshot() != nil
	if isSnap {
		if t.firstSnapshotAt.IsZero() {
			t.firstSnapshotAt = ts
		}
		if rm := env.GetSnapshot().GetRelayMap(); rm != nil {
			t.relayMapRev = rm.GetRevision()
		}
		if t.minEpochBase > 0 && (t.historyEpoch>>32) > t.minEpochBase && t.reconnectAt.IsZero() {
			t.reconnectAt = ts
		}
	}
	if d := env.GetDelta(); d != nil {
		if rm := d.GetRelayMapUpdate(); rm != nil && rm.GetRevision() > t.relayMapRev {
			t.relayMapRev = rm.GetRevision()
		}
	}
	if t.targetRelayRev > 0 && t.relayMapRev >= t.targetRelayRev && t.targetRelayAt.IsZero() {
		t.targetRelayAt = ts
	}
	notify := t.onUpdate
	t.mu.Unlock()

	// Never invoke callbacks while holding the lock.
	if notify != nil {
		notify()
	}
	return nil
}

// Observation returns a consistent copy of the tracker's counters.
func (t *NetmapTracker) Observation() NetmapObservation {
	t.mu.Lock()
	defer t.mu.Unlock()
	return NetmapObservation{
		HistoryEpoch:     t.historyEpoch,
		Seq:              t.seq,
		PolicyRevision:   t.policyRevision,
		RelayMapRevision: t.relayMapRev,
		TargetRelayRev:   t.targetRelayRev,
		TargetRelayAt:    t.targetRelayAt,
		MinEpochBase:     t.minEpochBase,
		ReconnectAt:      t.reconnectAt,
		FirstSnapshotAt:  t.firstSnapshotAt,
	}
}

// ArmRelayTarget prepares the single arrival slot before committing a relay-map update.
func (t *NetmapTracker) ArmRelayTarget(target uint64) {
	t.mu.Lock()
	t.targetRelayRev = target
	t.targetRelayAt = time.Time{}
	t.mu.Unlock()
}

// ArmReconnect prepares the single arrival slot before restarting the controller (ADR-114).
func (t *NetmapTracker) ArmReconnect(minEpochBase uint64) {
	t.mu.Lock()
	t.minEpochBase = minEpochBase
	t.reconnectAt = time.Time{}
	t.mu.Unlock()
}

// WaitForFanout waits until every tracker reaches targetRelayRev or timeout elapses.
func WaitForFanout(
	ctx context.Context,
	updated <-chan struct{},
	trackers []*NetmapTracker,
	targetRelayRev uint64,
	commitReturn time.Time,
	start time.Time,
	now func() time.Time,
	timeout time.Duration,
) FanoutSample {
	if now == nil {
		now = time.Now
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	collect := func() (received int, lastAt time.Time, done bool) {
		for _, tr := range trackers {
			obs := tr.Observation()
			if obs.TargetRelayRev == targetRelayRev && !obs.TargetRelayAt.IsZero() {
				received++
				if lastAt.IsZero() || obs.TargetRelayAt.After(lastAt) {
					lastAt = obs.TargetRelayAt
				}
			}
		}
		return received, lastAt, received == len(trackers)
	}

	for {
		received, lastAt, done := collect()
		if done {
			fromReturn := lastAt.Sub(commitReturn)
			if fromReturn < 0 {
				fromReturn = 0
			}
			fromStart := lastAt.Sub(start)
			if fromStart < 0 {
				fromStart = 0
			}
			return FanoutSample{
				FromReturn:    fromReturn,
				FromStart:     fromStart,
				ExpectedNodes: len(trackers),
				ReceivedNodes: received,
				MissingNodes:  0,
			}
		}
		select {
		case <-updated:
		case <-timer.C:
			received, lastAt, _ = collect()
			if lastAt.IsZero() {
				lastAt = now()
			}
			return FanoutSample{
				FromReturn:    max(lastAt.Sub(commitReturn), 0),
				FromStart:     max(lastAt.Sub(start), 0),
				ExpectedNodes: len(trackers),
				ReceivedNodes: received,
				MissingNodes:  len(trackers) - received,
			}
		case <-ctx.Done():
			received, lastAt, _ = collect()
			if lastAt.IsZero() {
				lastAt = now()
			}
			return FanoutSample{
				FromReturn:    max(lastAt.Sub(commitReturn), 0),
				FromStart:     max(lastAt.Sub(start), 0),
				ExpectedNodes: len(trackers),
				ReceivedNodes: received,
				MissingNodes:  len(trackers) - received,
			}
		}
	}
}

// WaitForAllConnected waits until every tracker received an initial snapshot (reconnect=false)
// or a fresh snapshot from a higher ADR-114 history_epoch base (reconnect=true).
func WaitForAllConnected(
	ctx context.Context,
	updated <-chan struct{},
	trackers []*NetmapTracker,
	reconnect bool,
	timeout time.Duration,
) (time.Time, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	collect := func() (done bool, lastAt time.Time) {
		count := 0
		for _, tr := range trackers {
			obs := tr.Observation()
			var at time.Time
			if reconnect {
				at = obs.ReconnectAt
			} else {
				at = obs.FirstSnapshotAt
			}
			if !at.IsZero() {
				count++
				if lastAt.IsZero() || at.After(lastAt) {
					lastAt = at
				}
			}
		}
		return count == len(trackers), lastAt
	}

	for {
		done, lastAt := collect()
		if done {
			return lastAt, nil
		}
		select {
		case <-updated:
		case <-timer.C:
			return time.Time{}, errFanoutTimeout
		case <-ctx.Done():
			return time.Time{}, ctx.Err()
		}
	}
}

func waitTimerContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
