package relayfeed

import (
	"errors"
	"net/netip"
	"sync"
	"time"
)

// Initial relay state feed limits (ADR-166, P2-04 section 13.8).
// This budget is separate from the agent ControlService admission budget (ADR-046).
const (
	// DefaultExchangeTimeout bounds the entire FetchState exchange (initial value).
	DefaultExchangeTimeout = 10 * time.Second
	// DefaultChallengeTTL bounds how long an issued challenge stays valid (initial value).
	DefaultChallengeTTL = 30 * time.Second
	// DefaultMaxConcurrentExchanges caps simultaneous FetchState exchanges (initial value).
	DefaultMaxConcurrentExchanges = 16
	// DefaultGlobalRatePerSec caps admitted exchanges per second overall (initial value).
	DefaultGlobalRatePerSec = 32
	// DefaultPerSourceRatePerMin caps admitted exchanges per minute per source address (initial value).
	DefaultPerSourceRatePerMin = 5
	// DefaultMaxTrackedSources caps entries in the per-source rate table (initial value).
	DefaultMaxTrackedSources = 4096
)

var errLimited = errors.New("relay feed admission limited")

type limiterConfig struct {
	maxConcurrent     int
	globalRatePerSec  int
	perSourcePerMin   int
	maxTrackedSources int
	now               func() time.Time
}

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

// limiter enforces relay-feed concurrency, global rate, and bounded per-source
// rate limits in a budget separate from internal/controller/transport.AdmissionController.
// transport's tokenBucket and bucket-table helpers are unexported and its AdmissionController
// hardcodes agent ADR-060 limits, so this package keeps the minimal standalone equivalent.
type limiter struct {
	mu                sync.Mutex
	now               func() time.Time
	maxConcurrent     int
	active            int
	global            *tokenBucket
	perSourceRate     float64
	perSourceBurst    float64
	maxTrackedSources int
	sources           map[netip.Addr]*tokenBucket
}

func newLimiter(cfg limiterConfig) *limiter {
	nowFn := cfg.now
	if nowFn == nil {
		nowFn = time.Now
	}
	start := nowFn()
	globalRate := float64(cfg.globalRatePerSec)
	perSourceBurst := float64(cfg.perSourcePerMin)
	return &limiter{
		now:               nowFn,
		maxConcurrent:     cfg.maxConcurrent,
		global:            newTokenBucket(globalRate, globalRate, start),
		perSourceRate:     perSourceBurst / 60.0,
		perSourceBurst:    perSourceBurst,
		maxTrackedSources: cfg.maxTrackedSources,
		sources:           make(map[netip.Addr]*tokenBucket),
	}
}

func (l *limiter) Acquire(source netip.Addr, hasSource bool) (func(), error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	if l.active >= l.maxConcurrent {
		return nil, errLimited
	}
	if !l.global.canTake(now) {
		return nil, errLimited
	}

	var srcBucket *tokenBucket
	if hasSource && source.IsValid() {
		key := source.Unmap()
		b, ok := l.sources[key]
		if !ok {
			if len(l.sources) >= l.maxTrackedSources {
				// Fail closed rather than evicting an active throttled source (AB-05).
				if !evictFullBucket(l.sources, now) {
					return nil, errLimited
				}
			}
			b = newTokenBucket(l.perSourceRate, l.perSourceBurst, now)
			l.sources[key] = b
		}
		if !b.canTake(now) {
			return nil, errLimited
		}
		srcBucket = b
	}

	l.global.take(now)
	if srcBucket != nil {
		srcBucket.take(now)
	}
	l.active++

	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			l.active--
			l.mu.Unlock()
		})
	}, nil
}

func (l *limiter) trackedSources() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.sources)
}

func evictFullBucket(m map[netip.Addr]*tokenBucket, now time.Time) bool {
	for k, b := range m {
		b.refill(now)
		if b.tokens >= b.burst {
			delete(m, k)
			return true
		}
	}
	return false
}
