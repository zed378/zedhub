package forward

import (
	"net/netip"
	"sync"
	"time"
)

// Initial resource limits, rate limits, and timers from P2-05 section 13.7 (initial value, ADR-179, SG-03).
const (
	MaxConcurrentTLSHandshakesPerIP  = 20
	MaxConcurrentTLSHandshakesGlobal = 200

	TLSHandshakeRatePerIP   = 10.0
	TLSHandshakeBurstPerIP  = 20.0
	TLSHandshakeRateGlobal  = 100.0
	TLSHandshakeBurstGlobal = 200.0

	AuthRatePerIP   = 20.0
	AuthBurstPerIP  = 40.0
	AuthRateGlobal  = 200.0
	AuthBurstGlobal = 400.0

	PairAdmitRateGlobal   = 200.0
	PairAdmitBurstGlobal  = 400.0
	PairAdmitRatePerConn  = 1.0
	PairAdmitBurstPerConn = 49.0

	HandshakeDeadline       = 10 * time.Second
	WriteDeadline           = 5 * time.Second
	CloseWriteDeadline      = 1 * time.Second
	KeepaliveInterval       = 20 * time.Second
	DeadPeerTimeout         = 60 * time.Second
	RevocationSweepInterval = 1 * time.Second
	ShutdownGrace           = 5 * time.Second

	MaxConnectionsGlobal  = 512
	MaxConnectionsPerNode = 1
	MaxPairsPerConnection = 49
	MaxPairsGlobal        = 4096

	NodeIngressFPS         = 4000.0
	NodeIngressFPSBurst    = 8000.0
	NodeIngressBytesPerSec = float64(10 << 20)
	NodeIngressBytesBurst  = float64(2 << 20)

	GlobalIngressFPS         = 40000.0
	GlobalIngressFPSBurst    = 80000.0
	GlobalIngressBytesPerSec = float64(50 << 20)
	GlobalIngressBytesBurst  = float64(10 << 20)

	MaxRateLimitEntries = 4096
)

type limits struct {
	maxConcurrentHSPerIP  int
	maxConcurrentHSGlobal int

	tlsHandshakeRatePerIP   float64
	tlsHandshakeBurstPerIP  float64
	tlsHandshakeRateGlobal  float64
	tlsHandshakeBurstGlobal float64

	authRatePerIP   float64
	authBurstPerIP  float64
	authRateGlobal  float64
	authBurstGlobal float64

	pairAdmitRateGlobal   float64
	pairAdmitBurstGlobal  float64
	pairAdmitRatePerConn  float64
	pairAdmitBurstPerConn float64

	handshakeDeadline       time.Duration
	writeDeadline           time.Duration
	closeWriteDeadline      time.Duration
	keepaliveInterval       time.Duration
	deadPeerTimeout         time.Duration
	revocationSweepInterval time.Duration
	shutdownGrace           time.Duration

	maxConnectionsGlobal  int
	maxPairsPerConnection int
	maxPairsGlobal        int

	pairQueueMaxPackets int
	pairQueueMaxBytes   int64
	connQueueMaxBytes   int64
	globalQueueMaxBytes int64
	controlQueueEntries int

	nodeIngressFPS         float64
	nodeIngressFPSBurst    float64
	nodeIngressBytesPerSec float64
	nodeIngressBytesBurst  float64

	globalIngressFPS         float64
	globalIngressFPSBurst    float64
	globalIngressBytesPerSec float64
	globalIngressBytesBurst  float64

	maxRateLimitEntries int
}

func defaultLimits() limits {
	return limits{
		maxConcurrentHSPerIP:     MaxConcurrentTLSHandshakesPerIP,
		maxConcurrentHSGlobal:    MaxConcurrentTLSHandshakesGlobal,
		tlsHandshakeRatePerIP:    TLSHandshakeRatePerIP,
		tlsHandshakeBurstPerIP:   TLSHandshakeBurstPerIP,
		tlsHandshakeRateGlobal:   TLSHandshakeRateGlobal,
		tlsHandshakeBurstGlobal:  TLSHandshakeBurstGlobal,
		authRatePerIP:            AuthRatePerIP,
		authBurstPerIP:           AuthBurstPerIP,
		authRateGlobal:           AuthRateGlobal,
		authBurstGlobal:          AuthBurstGlobal,
		pairAdmitRateGlobal:      PairAdmitRateGlobal,
		pairAdmitBurstGlobal:     PairAdmitBurstGlobal,
		pairAdmitRatePerConn:     PairAdmitRatePerConn,
		pairAdmitBurstPerConn:    PairAdmitBurstPerConn,
		handshakeDeadline:        HandshakeDeadline,
		writeDeadline:            WriteDeadline,
		closeWriteDeadline:       CloseWriteDeadline,
		keepaliveInterval:        KeepaliveInterval,
		deadPeerTimeout:          DeadPeerTimeout,
		revocationSweepInterval:  RevocationSweepInterval,
		shutdownGrace:            ShutdownGrace,
		maxConnectionsGlobal:     MaxConnectionsGlobal,
		maxPairsPerConnection:    MaxPairsPerConnection,
		maxPairsGlobal:           MaxPairsGlobal,
		pairQueueMaxPackets:      PairQueueMaxPackets,
		pairQueueMaxBytes:        PairQueueMaxBytes,
		connQueueMaxBytes:        ConnQueueMaxBytes,
		globalQueueMaxBytes:      GlobalQueueMaxBytes,
		controlQueueEntries:      ControlQueueEntries,
		nodeIngressFPS:           NodeIngressFPS,
		nodeIngressFPSBurst:      NodeIngressFPSBurst,
		nodeIngressBytesPerSec:   NodeIngressBytesPerSec,
		nodeIngressBytesBurst:    NodeIngressBytesBurst,
		globalIngressFPS:         GlobalIngressFPS,
		globalIngressFPSBurst:    GlobalIngressFPSBurst,
		globalIngressBytesPerSec: GlobalIngressBytesPerSec,
		globalIngressBytesBurst:  GlobalIngressBytesBurst,
		maxRateLimitEntries:      MaxRateLimitEntries,
	}
}

func (l limits) queueBounds() QueueBounds {
	return QueueBounds{
		pairMaxPackets: l.pairQueueMaxPackets,
		pairMaxBytes:   l.pairQueueMaxBytes,
		connMaxBytes:   l.connQueueMaxBytes,
		globalMaxBytes: l.globalQueueMaxBytes,
		controlEntries: l.controlQueueEntries,
	}
}

// sourceKey identifies a direct TCP peer IP (IPv4 exact, IPv6 /64 prefix,
// mirroring internal/relay/stunserver/ratelimit.go). Proxy headers are never used.
type sourceKey struct {
	prefix [16]byte
	kind   uint8 // 1 = v4, 2 = v6 /64, 3 = non-IP synthetic (e.g. net.Pipe tests)
}

func makeSourceKey(addr netip.Addr) sourceKey {
	if !addr.IsValid() {
		return sourceKey{kind: 3}
	}
	addr = addr.Unmap()
	if addr.Is4() {
		var k sourceKey
		b4 := addr.As4()
		copy(k.prefix[:4], b4[:])
		k.kind = 1
		return k
	}
	if addr.Is6() {
		var k sourceKey
		b16 := addr.As16()
		copy(k.prefix[:8], b16[:8])
		k.kind = 2
		return k
	}
	return sourceKey{kind: 3}
}

type tokenBucket struct {
	tokens float64
	last   time.Time
}

func newTokenBucket(burst float64, now time.Time) tokenBucket {
	return tokenBucket{tokens: burst, last: now}
}

func (b *tokenBucket) refill(now time.Time, rate, burst float64) {
	if now.After(b.last) {
		b.tokens += now.Sub(b.last).Seconds() * rate
		if b.tokens > burst {
			b.tokens = burst
		}
		b.last = now
	}
}

type ipRateEntry struct {
	key       sourceKey
	handshake tokenBucket
	auth      tokenBucket
	prev      int
	next      int
}

type ingressBucket struct {
	mu    sync.Mutex
	fps   tokenBucket
	bytes tokenBucket
}

func newIngressBucket(l limits, now time.Time) *ingressBucket {
	return &ingressBucket{
		fps:   newTokenBucket(l.nodeIngressFPSBurst, now),
		bytes: newTokenBucket(l.nodeIngressBytesBurst, now),
	}
}

type ingressResult uint8

const (
	ingressOK ingressResult = iota
	ingressRateNode
	ingressRateGlobal
)

// limiter enforces pre-TLS handshake concurrency/rate caps, auth and pair-admit
// limits, and node/global data ingress limits (P2-05 section 13.7, ADR-179).
type limiter struct {
	now func() time.Time
	lim limits

	hsSlotMu      sync.Mutex
	hsSlotsGlobal int
	hsSlotsByIP   map[sourceKey]int

	ipMu       sync.Mutex
	globalHS   tokenBucket
	globalAuth tokenBucket
	index      map[sourceKey]int
	entries    []ipRateEntry
	head       int
	tail       int

	pairAdmitMu     sync.Mutex
	globalPairAdmit tokenBucket

	globalIngressMu    sync.Mutex
	globalIngressFPS   tokenBucket
	globalIngressBytes tokenBucket
}

func newLimiter(now func() time.Time, l limits) *limiter {
	if now == nil {
		now = time.Now
	}
	if l.maxRateLimitEntries < 1 {
		l.maxRateLimitEntries = 1
	}
	t := now()
	return &limiter{
		now:                now,
		lim:                l,
		hsSlotsByIP:        make(map[sourceKey]int),
		globalHS:           newTokenBucket(l.tlsHandshakeBurstGlobal, t),
		globalAuth:         newTokenBucket(l.authBurstGlobal, t),
		index:              make(map[sourceKey]int, min(l.maxRateLimitEntries, 64)),
		entries:            make([]ipRateEntry, 0, min(l.maxRateLimitEntries, 64)),
		head:               -1,
		tail:               -1,
		globalPairAdmit:    newTokenBucket(l.pairAdmitBurstGlobal, t),
		globalIngressFPS:   newTokenBucket(l.globalIngressFPSBurst, t),
		globalIngressBytes: newTokenBucket(l.globalIngressBytesBurst, t),
	}
}

func (l *limiter) acquireHandshakeSlot(addr netip.Addr) (func(), bool) {
	key := makeSourceKey(addr)
	l.hsSlotMu.Lock()
	defer l.hsSlotMu.Unlock()
	if l.hsSlotsGlobal >= l.lim.maxConcurrentHSGlobal {
		return nil, false
	}
	if l.hsSlotsByIP[key] >= l.lim.maxConcurrentHSPerIP {
		return nil, false
	}
	l.hsSlotsGlobal++
	l.hsSlotsByIP[key]++
	var once sync.Once
	return func() {
		once.Do(func() {
			l.hsSlotMu.Lock()
			l.hsSlotsGlobal--
			if n := l.hsSlotsByIP[key] - 1; n <= 0 {
				delete(l.hsSlotsByIP, key)
			} else {
				l.hsSlotsByIP[key] = n
			}
			l.hsSlotMu.Unlock()
		})
	}, true
}

func (l *limiter) allowTLSHandshake(addr netip.Addr) bool {
	key := makeSourceKey(addr)
	l.ipMu.Lock()
	defer l.ipMu.Unlock()

	now := l.now()
	idx := l.touchOrInsertLocked(key, now)
	e := &l.entries[idx]
	e.handshake.refill(now, l.lim.tlsHandshakeRatePerIP, l.lim.tlsHandshakeBurstPerIP)
	if e.handshake.tokens < 1.0 {
		return false
	}
	l.globalHS.refill(now, l.lim.tlsHandshakeRateGlobal, l.lim.tlsHandshakeBurstGlobal)
	if l.globalHS.tokens < 1.0 {
		return false
	}
	e.handshake.tokens -= 1.0
	l.globalHS.tokens -= 1.0
	return true
}

func (l *limiter) allowAuth(addr netip.Addr) bool {
	key := makeSourceKey(addr)
	l.ipMu.Lock()
	defer l.ipMu.Unlock()

	now := l.now()
	idx := l.touchOrInsertLocked(key, now)
	e := &l.entries[idx]
	e.auth.refill(now, l.lim.authRatePerIP, l.lim.authBurstPerIP)
	if e.auth.tokens < 1.0 {
		return false
	}
	l.globalAuth.refill(now, l.lim.authRateGlobal, l.lim.authBurstGlobal)
	if l.globalAuth.tokens < 1.0 {
		return false
	}
	e.auth.tokens -= 1.0
	l.globalAuth.tokens -= 1.0
	return true
}

// allowPairAdmit enforces global and per-connection PAIR_ADMIT limits without
// per-IP limits (section 13.7: a node may admit 49 peers in one batch and
// several nodes can share one NAT address).
func (l *limiter) allowPairAdmit(connBucket *tokenBucket) bool {
	l.pairAdmitMu.Lock()
	defer l.pairAdmitMu.Unlock()

	now := l.now()
	connBucket.refill(now, l.lim.pairAdmitRatePerConn, l.lim.pairAdmitBurstPerConn)
	if connBucket.tokens < 1.0 {
		return false
	}
	l.globalPairAdmit.refill(now, l.lim.pairAdmitRateGlobal, l.lim.pairAdmitBurstGlobal)
	if l.globalPairAdmit.tokens < 1.0 {
		return false
	}
	connBucket.tokens -= 1.0
	l.globalPairAdmit.tokens -= 1.0
	return true
}

// allowIngress checks per-node FPS and byte limits before global limits so a
// single noisy node cannot exhaust the global ingress budget (AB-05, AB-08).
func (l *limiter) allowIngress(node *ingressBucket, payloadBytes int) ingressResult {
	cost := float64(payloadBytes)
	now := l.now()

	node.mu.Lock()
	node.fps.refill(now, l.lim.nodeIngressFPS, l.lim.nodeIngressFPSBurst)
	node.bytes.refill(now, l.lim.nodeIngressBytesPerSec, l.lim.nodeIngressBytesBurst)
	if node.fps.tokens < 1.0 || node.bytes.tokens < cost {
		node.mu.Unlock()
		return ingressRateNode
	}

	l.globalIngressMu.Lock()
	l.globalIngressFPS.refill(now, l.lim.globalIngressFPS, l.lim.globalIngressFPSBurst)
	l.globalIngressBytes.refill(now, l.lim.globalIngressBytesPerSec, l.lim.globalIngressBytesBurst)
	if l.globalIngressFPS.tokens < 1.0 || l.globalIngressBytes.tokens < cost {
		l.globalIngressMu.Unlock()
		node.mu.Unlock()
		return ingressRateGlobal
	}
	l.globalIngressFPS.tokens -= 1.0
	l.globalIngressBytes.tokens -= cost
	l.globalIngressMu.Unlock()

	node.fps.tokens -= 1.0
	node.bytes.tokens -= cost
	node.mu.Unlock()
	return ingressOK
}

func (l *limiter) ipBucketLen() int {
	l.ipMu.Lock()
	defer l.ipMu.Unlock()
	return len(l.entries)
}

func (l *limiter) touchOrInsertLocked(key sourceKey, now time.Time) int {
	if idx, exists := l.index[key]; exists {
		l.moveToFrontLocked(idx)
		return idx
	}
	if len(l.entries) < l.lim.maxRateLimitEntries {
		idx := len(l.entries)
		l.entries = append(l.entries, ipRateEntry{
			key:       key,
			handshake: newTokenBucket(l.lim.tlsHandshakeBurstPerIP, now),
			auth:      newTokenBucket(l.lim.authBurstPerIP, now),
			prev:      -1,
			next:      -1,
		})
		l.index[key] = idx
		l.pushFrontLocked(idx)
		return idx
	}
	// Evict least recently seen source in O(1) without heap allocation.
	idx := l.tail
	delete(l.index, l.entries[idx].key)
	l.entries[idx].key = key
	l.entries[idx].handshake = newTokenBucket(l.lim.tlsHandshakeBurstPerIP, now)
	l.entries[idx].auth = newTokenBucket(l.lim.authBurstPerIP, now)
	l.index[key] = idx
	l.moveToFrontLocked(idx)
	return idx
}

func (l *limiter) pushFrontLocked(idx int) {
	l.entries[idx].prev = -1
	l.entries[idx].next = l.head
	if l.head != -1 {
		l.entries[l.head].prev = idx
	} else {
		l.tail = idx
	}
	l.head = idx
}

func (l *limiter) moveToFrontLocked(idx int) {
	if idx == l.head {
		return
	}
	prev := l.entries[idx].prev
	next := l.entries[idx].next
	if prev != -1 {
		l.entries[prev].next = next
	}
	if next != -1 {
		l.entries[next].prev = prev
	} else {
		l.tail = prev
	}
	l.pushFrontLocked(idx)
}
