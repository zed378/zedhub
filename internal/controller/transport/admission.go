// Package transport implements the controller's bounded TLS 1.3 / HTTP/2
// server, ADR-060 pre-auth admission gates, ADR-049/ADR-084 origin mTLS, and
// the ADR-067 ControlService.Connect stream boundary (P1-06).
package transport

import (
	"errors"
	"net/netip"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
)

// Approved ADR-060 pre-auth admission limits (all initial values).
const (
	MaxTLSHandshakesPerSource = 20
	MaxGlobalTLSHandshakes    = 200
	TLSRatePerSourcePerSec    = 10.0
	TLSBurstPerSource         = 20.0
	TLSGlobalRatePerSec       = 100.0
	TLSGlobalBurst            = 200.0

	HelloChallengePerSourcePerSec = 20.0
	HelloChallengeBurstPerSource  = 40.0
	HelloChallengeGlobalPerSec    = 200.0
	HelloChallengeGlobalBurst     = 400.0
	HelloChallengeIdentityPerSec  = 5.0
	HelloChallengeIdentityBurst   = 10.0
	MaxHelloChallengeInFlight     = 64

	ProofVerifyGlobalPerSec   = 100.0
	ProofVerifyGlobalBurst    = 200.0
	ProofVerifyIdentityPerSec = 5.0
	ProofVerifyIdentityBurst  = 10.0
	MaxProofVerifyWorkers     = 32

	maxTrackedAdmissionBuckets = 8192 // Bounded bucket maps prevent memory growth under spoofed churn.
)

// ErrAdmissionExhausted indicates an ADR-046 or ADR-060 slot/bucket cap was hit.
var ErrAdmissionExhausted = errors.New("admission budget exhausted")

type tokenBucket struct {
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func newTokenBucket(rate, burst float64, now time.Time) *tokenBucket {
	return &tokenBucket{
		rate:   rate,
		burst:  burst,
		tokens: burst,
		last:   now,
	}
}

func (b *tokenBucket) refill(now time.Time) {
	if now.After(b.last) {
		elapsed := now.Sub(b.last).Seconds()
		b.tokens += elapsed * b.rate
		if b.tokens > b.burst {
			b.tokens = b.burst
		}
		b.last = now
	}
}

func (b *tokenBucket) canTake(now time.Time) bool {
	b.refill(now)
	return b.tokens >= 1.0
}

func (b *tokenBucket) take(now time.Time) {
	b.refill(now)
	b.tokens -= 1.0
}

// AdmissionSnapshot reports secret-free counts and concurrency gauges (ADR-060, DET-02).
type AdmissionSnapshot struct {
	TLSHandshakesAccepted     uint64
	TLSConcurrencyRejected    uint64
	TLSRateRejected           uint64
	HelloChallengeAccepted    uint64
	HelloChallengeRateReject  uint64
	HelloChallengeSlotReject  uint64
	ChallengeIdentityRejected uint64
	ProofVerifyAccepted       uint64
	ProofVerifyRateRejected   uint64
	ProofVerifyWorkerRejected uint64
	SourceAttributedCount     uint64
	SourceUnavailableCount    uint64
	HandshakeDeadlineExpired  uint64
	StreamCapRejected         uint64
	StreamReplaced            uint64
	QueueOverflowClosed       uint64
	WriteDeadlineClosed       uint64
	StreamJoinTimeout         uint64
	KeepaliveSent             uint64
	KeepaliveSkipped          uint64

	ActiveTLSHandshakes int
	PeakTLSHandshakes   int
	ActiveHelloHandlers int
	PeakHelloHandlers   int
	ActiveProofWorkers  int
	PeakProofWorkers    int
	ActiveStreams       int
	PeakStreams         int
}

// AdmissionController enforces ADR-060 pre-auth concurrency and rate limits
// using a monotonic clock with zero waiting queues.
type AdmissionController struct {
	mu  sync.Mutex
	now func() time.Time

	activeTLS         int
	peakTLS           int
	sourceTLSActive   map[netip.Addr]int
	globalTLSRate     *tokenBucket
	sourceTLSRates    map[netip.Addr]*tokenBucket
	tlsAccepted       uint64
	tlsConcReject     uint64
	tlsRateReject     uint64
	srcAvailCount     uint64
	srcUnavailCount   uint64
	deadlineExpired   uint64
	streamCapReject   uint64
	streamReplaced    uint64
	queueOverflow     uint64
	writeTimeout      uint64
	streamJoinTimeout uint64
	keepaliveSent     uint64
	keepaliveSkipped  uint64
	activeStreams     int
	peakStreams       int

	activeHello      int
	peakHello        int
	globalHelloRate  *tokenBucket
	sourceHelloRates map[netip.Addr]*tokenBucket
	identHelloRates  map[[controlproto.Ed25519PublicKeySize]byte]*tokenBucket
	helloAccepted    uint64
	helloRateReject  uint64
	helloSlotReject  uint64
	identHelloReject uint64

	activeProofWorkers int
	peakProofWorkers   int
	globalProofRate    *tokenBucket
	identProofRates    map[[controlproto.Ed25519PublicKeySize]byte]*tokenBucket
	proofAccepted      uint64
	proofRateReject    uint64
	proofWorkerReject  uint64
}

// NewAdmissionController initializes an ADR-060 admission gate. If nowFn is nil,
// time.Now is used (monotonic elapsed time via Time.Sub).
func NewAdmissionController(nowFn func() time.Time) *AdmissionController {
	if nowFn == nil {
		nowFn = time.Now
	}
	start := nowFn()
	return &AdmissionController{
		now:              nowFn,
		sourceTLSActive:  make(map[netip.Addr]int),
		globalTLSRate:    newTokenBucket(TLSGlobalRatePerSec, TLSGlobalBurst, start),
		sourceTLSRates:   make(map[netip.Addr]*tokenBucket),
		globalHelloRate:  newTokenBucket(HelloChallengeGlobalPerSec, HelloChallengeGlobalBurst, start),
		sourceHelloRates: make(map[netip.Addr]*tokenBucket),
		identHelloRates:  make(map[[controlproto.Ed25519PublicKeySize]byte]*tokenBucket),
		globalProofRate:  newTokenBucket(ProofVerifyGlobalPerSec, ProofVerifyGlobalBurst, start),
		identProofRates:  make(map[[controlproto.Ed25519PublicKeySize]byte]*tokenBucket),
	}
}

// AcquireTLSHandshake enforces TLS handshake concurrency (20/source, 200/global)
// and rate (10/s b20 per source, 100/s b200 global) before starting TLS work.
func (a *AdmissionController) AcquireTLSHandshake(source netip.Addr, hasSource bool) (func(), error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	now := a.now()
	if hasSource {
		a.srcAvailCount++
	} else {
		a.srcUnavailCount++
	}

	if a.activeTLS >= MaxGlobalTLSHandshakes {
		a.tlsConcReject++
		return nil, ErrAdmissionExhausted
	}
	if hasSource && a.sourceTLSActive[source] >= MaxTLSHandshakesPerSource {
		a.tlsConcReject++
		return nil, ErrAdmissionExhausted
	}

	if !a.globalTLSRate.canTake(now) {
		a.tlsRateReject++
		return nil, ErrAdmissionExhausted
	}
	var srcBucket *tokenBucket
	if hasSource {
		srcBucket = getOrCreateAddrBucket(a.sourceTLSRates, source, TLSRatePerSourcePerSec, TLSBurstPerSource, now)
		if !srcBucket.canTake(now) {
			a.tlsRateReject++
			return nil, ErrAdmissionExhausted
		}
	}

	a.globalTLSRate.take(now)
	if srcBucket != nil {
		srcBucket.take(now)
	}
	a.activeTLS++
	if a.activeTLS > a.peakTLS {
		a.peakTLS = a.activeTLS
	}
	if hasSource {
		a.sourceTLSActive[source]++
	}
	a.tlsAccepted++

	var once sync.Once
	return func() {
		once.Do(func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			a.activeTLS--
			if hasSource {
				if cur := a.sourceTLSActive[source] - 1; cur <= 0 {
					delete(a.sourceTLSActive, source)
				} else {
					a.sourceTLSActive[source] = cur
				}
			}
		})
	}, nil
}

// AdmitHelloChallenge enforces hello/challenge rate limits (20/s b40 per source,
// 200/s b400 global) and handler concurrency (64 global) BEFORE parsing (ADR-060).
func (a *AdmissionController) AdmitHelloChallenge(source netip.Addr, hasSource bool) (func(), error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	now := a.now()
	if hasSource {
		a.srcAvailCount++
	} else {
		a.srcUnavailCount++
	}

	if a.activeHello >= MaxHelloChallengeInFlight {
		a.helloSlotReject++
		return nil, ErrAdmissionExhausted
	}
	if !a.globalHelloRate.canTake(now) {
		a.helloRateReject++
		return nil, ErrAdmissionExhausted
	}
	var srcBucket *tokenBucket
	if hasSource {
		srcBucket = getOrCreateAddrBucket(a.sourceHelloRates, source, HelloChallengePerSourcePerSec, HelloChallengeBurstPerSource, now)
		if !srcBucket.canTake(now) {
			a.helloRateReject++
			return nil, ErrAdmissionExhausted
		}
	}

	a.globalHelloRate.take(now)
	if srcBucket != nil {
		srcBucket.take(now)
	}
	a.activeHello++
	if a.activeHello > a.peakHello {
		a.peakHello = a.activeHello
	}
	a.helloAccepted++

	var once sync.Once
	return func() {
		once.Do(func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			a.activeHello--
		})
	}, nil
}

// AdmitChallengeIdentity enforces the per-machine-identity rate limit (5/s b10)
// before issuing a challenge (ADR-060).
func (a *AdmissionController) AdmitChallengeIdentity(machinePubKey [controlproto.Ed25519PublicKeySize]byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	now := a.now()
	bucket := getOrCreateKeyBucket(a.identHelloRates, machinePubKey, HelloChallengeIdentityPerSec, HelloChallengeIdentityBurst, now)
	if !bucket.canTake(now) {
		a.identHelloReject++
		return ErrAdmissionExhausted
	}
	bucket.take(now)
	return nil
}

// AcquireProofVerification enforces Ed25519 verification rate (100/s b200 global,
// 5/s b10 per identity) and the 32-worker ceiling with zero queue (ADR-060).
func (a *AdmissionController) AcquireProofVerification(machinePubKey [controlproto.Ed25519PublicKeySize]byte) (func(), error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	now := a.now()
	if a.activeProofWorkers >= MaxProofVerifyWorkers {
		a.proofWorkerReject++
		return nil, ErrAdmissionExhausted
	}
	if !a.globalProofRate.canTake(now) {
		a.proofRateReject++
		return nil, ErrAdmissionExhausted
	}
	identBucket := getOrCreateKeyBucket(a.identProofRates, machinePubKey, ProofVerifyIdentityPerSec, ProofVerifyIdentityBurst, now)
	if !identBucket.canTake(now) {
		a.proofRateReject++
		return nil, ErrAdmissionExhausted
	}

	a.globalProofRate.take(now)
	identBucket.take(now)
	a.activeProofWorkers++
	if a.activeProofWorkers > a.peakProofWorkers {
		a.peakProofWorkers = a.activeProofWorkers
	}
	a.proofAccepted++

	var once sync.Once
	return func() {
		once.Do(func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			a.activeProofWorkers--
		})
	}, nil
}

func (a *AdmissionController) recordHandshakeTimeout() {
	a.mu.Lock()
	a.deadlineExpired++
	a.mu.Unlock()
}

func (a *AdmissionController) recordStreamRejected() {
	a.mu.Lock()
	a.streamCapReject++
	a.mu.Unlock()
}

func (a *AdmissionController) recordStreamReplaced() {
	a.mu.Lock()
	a.streamReplaced++
	a.mu.Unlock()
}

func (a *AdmissionController) recordQueueOverflow() {
	a.mu.Lock()
	a.queueOverflow++
	a.mu.Unlock()
}

func (a *AdmissionController) recordWriteTimeout() {
	a.mu.Lock()
	a.writeTimeout++
	a.mu.Unlock()
}

func (a *AdmissionController) recordStreamJoinTimeout() {
	a.mu.Lock()
	a.streamJoinTimeout++
	a.mu.Unlock()
}

func (a *AdmissionController) recordKeepaliveSent() {
	a.mu.Lock()
	a.keepaliveSent++
	a.mu.Unlock()
}

func (a *AdmissionController) recordKeepaliveSkipped() {
	a.mu.Lock()
	a.keepaliveSkipped++
	a.mu.Unlock()
}

func (a *AdmissionController) updateStreamGauge(active int) {
	a.mu.Lock()
	a.activeStreams = active
	if active > a.peakStreams {
		a.peakStreams = active
	}
	a.mu.Unlock()
}

// Snapshot returns a point-in-time copy of all secret-free admission metrics.
func (a *AdmissionController) Snapshot() AdmissionSnapshot {
	a.mu.Lock()
	defer a.mu.Unlock()
	return AdmissionSnapshot{
		TLSHandshakesAccepted:     a.tlsAccepted,
		TLSConcurrencyRejected:    a.tlsConcReject,
		TLSRateRejected:           a.tlsRateReject,
		HelloChallengeAccepted:    a.helloAccepted,
		HelloChallengeRateReject:  a.helloRateReject,
		HelloChallengeSlotReject:  a.helloSlotReject,
		ChallengeIdentityRejected: a.identHelloReject,
		ProofVerifyAccepted:       a.proofAccepted,
		ProofVerifyRateRejected:   a.proofRateReject,
		ProofVerifyWorkerRejected: a.proofWorkerReject,
		SourceAttributedCount:     a.srcAvailCount,
		SourceUnavailableCount:    a.srcUnavailCount,
		HandshakeDeadlineExpired:  a.deadlineExpired,
		StreamCapRejected:         a.streamCapReject,
		StreamReplaced:            a.streamReplaced,
		QueueOverflowClosed:       a.queueOverflow,
		WriteDeadlineClosed:       a.writeTimeout,
		StreamJoinTimeout:         a.streamJoinTimeout,
		KeepaliveSent:             a.keepaliveSent,
		KeepaliveSkipped:          a.keepaliveSkipped,
		ActiveTLSHandshakes:       a.activeTLS,
		PeakTLSHandshakes:         a.peakTLS,
		ActiveHelloHandlers:       a.activeHello,
		PeakHelloHandlers:         a.peakHello,
		ActiveProofWorkers:        a.activeProofWorkers,
		PeakProofWorkers:          a.peakProofWorkers,
		ActiveStreams:             a.activeStreams,
		PeakStreams:               a.peakStreams,
	}
}

func getOrCreateAddrBucket(m map[netip.Addr]*tokenBucket, key netip.Addr, rate, burst float64, now time.Time) *tokenBucket {
	if b, ok := m[key]; ok {
		return b
	}
	if len(m) >= maxTrackedAdmissionBuckets {
		evictFullOrOldestAddr(m, now)
	}
	b := newTokenBucket(rate, burst, now)
	m[key] = b
	return b
}

func getOrCreateKeyBucket(m map[[controlproto.Ed25519PublicKeySize]byte]*tokenBucket, key [controlproto.Ed25519PublicKeySize]byte, rate, burst float64, now time.Time) *tokenBucket {
	if b, ok := m[key]; ok {
		return b
	}
	if len(m) >= maxTrackedAdmissionBuckets {
		evictFullOrOldestKey(m, now)
	}
	b := newTokenBucket(rate, burst, now)
	m[key] = b
	return b
}

func evictFullOrOldestAddr(m map[netip.Addr]*tokenBucket, now time.Time) {
	var oldestKey netip.Addr
	var oldestTime time.Time
	first := true
	for k, b := range m {
		b.refill(now)
		if b.tokens >= b.burst {
			delete(m, k)
			return
		}
		if first || b.last.Before(oldestTime) {
			oldestKey = k
			oldestTime = b.last
			first = false
		}
	}
	if !first {
		delete(m, oldestKey)
	}
}

func evictFullOrOldestKey(m map[[controlproto.Ed25519PublicKeySize]byte]*tokenBucket, now time.Time) {
	var oldestKey [controlproto.Ed25519PublicKeySize]byte
	var oldestTime time.Time
	first := true
	for k, b := range m {
		b.refill(now)
		if b.tokens >= b.burst {
			delete(m, k)
			return
		}
		if first || b.last.Before(oldestTime) {
			oldestKey = k
			oldestTime = b.last
			first = false
		}
	}
	if !first {
		delete(m, oldestKey)
	}
}
