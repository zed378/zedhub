// Package dns implements the loopback-only local DNS resolver for zedhubd (ADR-209).
// It never logs and never places query names, addresses, or peer names in errors or reasons (AB-21).
package dns

import (
	"container/list"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zed378/zedhub/internal/dnsconf"
	"golang.org/x/net/dns/dnsmessage"
)

// Fixed reasons passed to Options.Observe (AB-21).
const (
	ReasonUpstreamFailed = "upstream_failed"
	ReasonUpstreamLoop   = "upstream_loop"
	ReasonMalformed      = "malformed"
	ReasonRateLimited    = "rate_limited"
)

// Resolver limits (ADR-209, P3-09 section 07). All values are initial values.
const (
	maxUDPQueryBytes     = 512             // initial value
	maxEDNSUDPBytes      = 1232            // initial value
	maxUDPAnswerBytes    = 512             // initial value
	maxTCPMessageBytes   = 4096            // initial value
	maxUpstreamReadBytes = 4096            // initial value
	maxUDPHandlers       = 64              // initial value
	maxTCPConns          = 16              // initial value
	maxTCPQueriesPerConn = 8               // initial value
	tcpConnDeadline      = 5 * time.Second // initial value
	maxUpstreamInflight  = 64              // initial value
	upstreamTryTimeout   = 2 * time.Second // initial value
	maxUpstreamTries     = 2               // initial value
	totalRatePerSec      = 200             // initial value
	totalRateBurst       = 400             // initial value
	upstreamRatePerSec   = 50              // initial value
	upstreamRateBurst    = 100             // initial value
	cacheMaxEntries      = 1024            // initial value
	cacheMaxBytes        = 1 << 20         // initial value
	maxPositiveCacheTTL  = 60              // initial value
	maxNegativeCacheTTL  = 15              // initial value
	internalTTL          = 5               // initial value
	observeInterval      = time.Minute     // initial value
	maxCompressionJumps  = 16              // initial value
	maxNameBytes         = 253             // initial value
	maxLabelBytes        = 63              // initial value
	maxLabels            = 127             // initial value
	maxRRsPerSection     = 64              // initial value
	maxTotalRRs          = 128             // initial value
	maxPreviousResolvers = 8               // initial value
	maxBindAttempts      = 8               // initial value
	maxUpstreamPackets   = 16              // initial value
	dnsHeaderLen         = 12
	ednsVersion          = 0
)

const (
	typeAXFR dnsmessage.Type = 252
	typeIXFR dnsmessage.Type = 251
	typeANY  dnsmessage.Type = 255
)

var (
	errListenNotLoopback = errors.New("dns listen address must be loopback without zone")
	errAlreadyStarted    = errors.New("dns server already started")
	errBindFailed        = errors.New("dns server failed to bind udp and tcp on the same port")
	errMalformedMessage  = errors.New("malformed dns message")
	errUpstreamMismatch  = errors.New("upstream dns answer mismatch")
	errUpstreamOversized = errors.New("upstream dns answer too large")
)

// Host maps a node label to its assigned overlay addresses.
type Host struct {
	Name  string
	Addrs []netip.Addr
}

// Config is the immutable DNS view pushed by the agent on netmap changes.
type Config struct {
	BaseDomain  string
	NetworkName string
	Overlay     []netip.Prefix
	Hosts       []Host
	Routes      []dnsconf.Route
}

// Options configures a Server.
type Options struct {
	Listen   netip.AddrPort
	Previous func() []netip.AddrPort
	Observe  func(reason string)
}

// Server serves internal names, overlay reverse lookups, split routes, and
// forwarded queries on a loopback UDP and TCP port.
type Server struct {
	opts Options
	now  func() time.Time

	table atomic.Pointer[table]

	cache           *responseCache
	totalLimiter    *tokenBucket
	upstreamLimiter *tokenBucket
	upstreamSem     chan struct{}
	udpSem          chan struct{}
	tcpSem          chan struct{}
	observer        *rateObserver

	mu          sync.Mutex
	started     bool
	closed      bool
	addr        netip.AddrPort
	udpConn     *net.UDPConn
	tcpLn       *net.TCPListener
	ctx         context.Context
	cancel      context.CancelFunc
	activeConns map[*net.TCPConn]struct{}
	wg          sync.WaitGroup
}

// New validates Options and returns a stopped Server.
func New(opts Options) (*Server, error) {
	if !opts.Listen.IsValid() || opts.Listen.Addr().Zone() != "" || !opts.Listen.Addr().Unmap().IsLoopback() {
		return nil, errListenNotLoopback
	}
	opts.Listen = netip.AddrPortFrom(opts.Listen.Addr().Unmap(), opts.Listen.Port())
	nowFn := time.Now
	s := &Server{
		opts:            opts,
		now:             nowFn,
		cache:           newResponseCache(cacheMaxEntries, cacheMaxBytes),
		totalLimiter:    newTokenBucket(totalRatePerSec, totalRateBurst, nowFn()),
		upstreamLimiter: newTokenBucket(upstreamRatePerSec, upstreamRateBurst, nowFn()),
		upstreamSem:     make(chan struct{}, maxUpstreamInflight),
		udpSem:          make(chan struct{}, maxUDPHandlers),
		tcpSem:          make(chan struct{}, maxTCPConns),
		observer:        newRateObserver(opts.Observe, observeInterval),
		activeConns:     make(map[*net.TCPConn]struct{}),
	}
	s.table.Store(emptyTable(0))
	return s, nil
}

// Start binds UDP and TCP on the same loopback port and launches the accept loops.
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return errAlreadyStarted
	}
	if s.closed {
		return net.ErrClosed
	}

	tcpLn, udpConn, bound, err := bindPair(s.opts.Listen)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	s.tcpLn = tcpLn
	s.udpConn = udpConn
	s.addr = bound
	s.ctx = ctx
	s.cancel = cancel
	s.started = true

	s.wg.Add(2)
	go s.serveUDP(udpConn)
	go s.serveTCP(tcpLn)
	return nil
}

func bindPair(listen netip.AddrPort) (*net.TCPListener, *net.UDPConn, netip.AddrPort, error) {
	attempts := 1
	if listen.Port() == 0 {
		attempts = maxBindAttempts
	}
	for range attempts {
		tcpLn, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(listen))
		if err != nil {
			return nil, nil, netip.AddrPort{}, err
		}
		tcpAddr, ok := tcpLn.Addr().(*net.TCPAddr)
		if !ok {
			_ = tcpLn.Close()
			return nil, nil, netip.AddrPort{}, errBindFailed
		}
		bound := tcpAddr.AddrPort()
		bound = netip.AddrPortFrom(bound.Addr().Unmap(), bound.Port())
		udpConn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(bound))
		if err != nil {
			_ = tcpLn.Close()
			if listen.Port() == 0 {
				continue
			}
			return nil, nil, netip.AddrPort{}, err
		}
		return tcpLn, udpConn, bound, nil
	}
	return nil, nil, netip.AddrPort{}, errBindFailed
}

// Close stops listeners, cancels in-flight work, and waits for all goroutines.
// It is safe to call more than once or before Start.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		s.wg.Wait()
		return nil
	}
	s.closed = true
	cancel := s.cancel
	udpConn := s.udpConn
	tcpLn := s.tcpLn
	conns := make([]*net.TCPConn, 0, len(s.activeConns))
	for c := range s.activeConns {
		conns = append(conns, c)
	}
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	var firstErr error
	if udpConn != nil {
		if err := udpConn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			firstErr = err
		}
	}
	if tcpLn != nil {
		if err := tcpLn.Close(); err != nil && !errors.Is(err, net.ErrClosed) && firstErr == nil {
			firstErr = err
		}
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	return firstErr
}

// Set replaces the DNS table atomically and empties the response cache.
// A nil config disables the internal zone while keeping Previous forwarding.
func (s *Server) Set(cfg *Config) {
	newTbl := compileConfig(cfg)
	// Bump generation and clear cache before storing newTbl so no answer started
	// under the previous table can enter the new table's cache.
	s.cache.mu.Lock()
	s.cache.gen++
	newTbl.gen = s.cache.gen
	s.cache.clearLocked()
	s.table.Store(newTbl)
	s.cache.mu.Unlock()
}

// Flush empties the response cache without replacing the table.
func (s *Server) Flush() {
	s.cache.mu.Lock()
	s.cache.gen++
	s.cache.clearLocked()
	s.cache.mu.Unlock()
}

// Addr returns the bound loopback address after Start, or the configured address before Start.
func (s *Server) Addr() netip.AddrPort {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.addr.IsValid() {
		return s.addr
	}
	return s.opts.Listen
}

func (s *Server) emitObserve(reason string) {
	s.observer.emit(reason, s.now())
}

func (s *Server) serveUDP(conn *net.UDPConn) {
	defer s.wg.Done()
	buf := make([]byte, maxEDNSUDPBytes+1)
	for {
		n, src, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || s.isClosed() {
				return
			}
			continue
		}
		if !src.IsValid() || !src.Addr().Unmap().IsLoopback() {
			continue
		}
		if n < dnsHeaderLen || n > maxEDNSUDPBytes {
			s.emitObserve(ReasonMalformed)
			continue
		}
		if !s.totalLimiter.allow(s.now()) {
			s.emitObserve(ReasonRateLimited)
			continue
		}
		select {
		case s.udpSem <- struct{}{}:
		default:
			// Drop excess UDP queries without queueing (AB-04).
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		s.wg.Add(1)
		go func(raw []byte, dst netip.AddrPort) {
			defer func() {
				<-s.udpSem
				s.wg.Done()
			}()
			resp, ok := s.handleQuery(s.ctx, raw, true)
			if !ok || len(resp) == 0 {
				return
			}
			_, _ = conn.WriteToUDPAddrPort(resp, dst)
		}(pkt, src)
	}
}

func (s *Server) serveTCP(ln *net.TCPListener) {
	defer s.wg.Done()
	for {
		conn, err := ln.AcceptTCP()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || s.isClosed() {
				return
			}
			continue
		}
		tcpAddr, ok := conn.RemoteAddr().(*net.TCPAddr)
		if !ok || !tcpAddr.AddrPort().Addr().Unmap().IsLoopback() {
			_ = conn.Close()
			continue
		}
		select {
		case s.tcpSem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		if !s.trackConn(conn) {
			<-s.tcpSem
			_ = conn.Close()
			return
		}
		s.wg.Add(1)
		go func(c *net.TCPConn) {
			defer func() {
				s.untrackConn(c)
				_ = c.Close()
				<-s.tcpSem
				s.wg.Done()
			}()
			s.serveTCPConn(c)
		}(conn)
	}
}

func (s *Server) serveTCPConn(conn *net.TCPConn) {
	var lenBuf [2]byte
	for range maxTCPQueriesPerConn {
		if s.ctx.Err() != nil {
			return
		}
		if err := conn.SetDeadline(time.Now().Add(tcpConnDeadline)); err != nil {
			return
		}
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		// Check message length before allocating the read buffer (AB-04).
		if msgLen < dnsHeaderLen || msgLen > maxTCPMessageBytes {
			s.emitObserve(ReasonMalformed)
			return
		}
		if !s.totalLimiter.allow(s.now()) {
			s.emitObserve(ReasonRateLimited)
			return
		}
		pkt := make([]byte, msgLen)
		if _, err := io.ReadFull(conn, pkt); err != nil {
			return
		}
		resp, ok := s.handleQuery(s.ctx, pkt, false)
		if !ok || len(resp) == 0 || len(resp) > maxTCPMessageBytes {
			return
		}
		if err := conn.SetWriteDeadline(time.Now().Add(tcpConnDeadline)); err != nil {
			return
		}
		var outLen [2]byte
		binary.BigEndian.PutUint16(outLen[:], uint16(len(resp))) // #nosec G115 -- bounded above.
		if _, err := conn.Write(outLen[:]); err != nil {
			return
		}
		if _, err := conn.Write(resp); err != nil {
			return
		}
	}
}

func (s *Server) trackConn(c *net.TCPConn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.activeConns[c] = struct{}{}
	return true
}

func (s *Server) untrackConn(c *net.TCPConn) {
	s.mu.Lock()
	delete(s.activeConns, c)
	s.mu.Unlock()
}

func (s *Server) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *Server) handleQuery(ctx context.Context, raw []byte, isUDP bool) ([]byte, bool) {
	q, err := parseQuery(raw, isUDP)
	if err != nil {
		s.emitObserve(ReasonMalformed)
		return nil, false
	}
	if q.opCode != 0 {
		return s.finalizeResponse(buildErrorResponse(q, dnsmessage.RCodeNotImplemented, false), q, isUDP), true
	}
	if q.question.Class != dnsmessage.ClassINET || isRefusedType(q.question.Type) {
		return s.finalizeResponse(buildErrorResponse(q, dnsmessage.RCodeRefused, false), q, isUDP), true
	}

	gen := s.cache.generation()
	tbl := s.table.Load()

	if resp, handled := tbl.resolveLocal(q); handled {
		return s.finalizeResponse(resp, q, isUDP), true
	}

	var servers []netip.AddrPort
	if route, ok := tbl.matchRoute(q.labels); ok {
		servers = route.servers
	} else if s.opts.Previous != nil {
		prev := s.opts.Previous()
		if len(prev) > maxPreviousResolvers {
			prev = prev[:maxPreviousResolvers]
		}
		servers = prev
	}

	resp := s.forward(ctx, tbl, gen, q, servers)
	return s.finalizeResponse(resp, q, isUDP), true
}

func (s *Server) finalizeResponse(resp []byte, q parsedQuery, isUDP bool) []byte {
	if len(resp) == 0 {
		return buildErrorResponse(q, dnsmessage.RCodeServerFailure, false)
	}
	if isUDP {
		if len(resp) > q.maxUDPAnswer {
			return buildTruncatedResponse(q)
		}
		return resp
	}
	if len(resp) > maxTCPMessageBytes {
		return buildErrorResponse(q, dnsmessage.RCodeServerFailure, false)
	}
	return resp
}

func isRefusedType(t dnsmessage.Type) bool {
	return t == typeANY || t == typeAXFR || t == typeIXFR
}

// rateObserver invokes fn at most once per interval for each reason.
type rateObserver struct {
	fn       func(reason string)
	interval time.Duration

	mu   sync.Mutex
	last map[string]time.Time
}

func newRateObserver(fn func(reason string), interval time.Duration) *rateObserver {
	return &rateObserver{
		fn:       fn,
		interval: interval,
		last:     make(map[string]time.Time),
	}
}

func (o *rateObserver) emit(reason string, now time.Time) {
	if o.fn == nil {
		return
	}
	o.mu.Lock()
	if prev, ok := o.last[reason]; ok && now.Sub(prev) < o.interval {
		o.mu.Unlock()
		return
	}
	o.last[reason] = now
	o.mu.Unlock()
	o.fn(reason)
}

// tokenBucket is a mutex-guarded token bucket driven by an injected clock.
type tokenBucket struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func newTokenBucket(ratePerSec, burst int, now time.Time) *tokenBucket {
	return &tokenBucket{
		rate:   float64(ratePerSec),
		burst:  float64(burst),
		tokens: float64(burst),
		last:   now,
	}
}

// setClock must run before Start: the serve loops read s.now without a lock.
func (s *Server) setClock(now func() time.Time) {
	s.now = now
	t := now()
	s.totalLimiter.reset(t)
	s.upstreamLimiter.reset(t)
}

func (b *tokenBucket) reset(now time.Time) {
	b.mu.Lock()
	b.tokens = b.burst
	b.last = now
	b.mu.Unlock()
}

func (b *tokenBucket) allow(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if elapsed := now.Sub(b.last); elapsed > 0 {
		b.tokens += elapsed.Seconds() * b.rate
		if b.tokens > b.burst {
			b.tokens = b.burst
		}
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

type cacheKey struct {
	name   string
	qType  dnsmessage.Type
	qClass dnsmessage.Class
	rd     bool
}

type cacheEntry struct {
	key       cacheKey
	wire      []byte
	storedAt  time.Time
	expiresAt time.Time
	ttl       uint32
	size      int
	elem      *list.Element
}

// responseCache is a bounded LRU cache keyed by generation-scoped query tuples.
type responseCache struct {
	maxEntries int
	maxBytes   int

	mu      sync.Mutex
	gen     uint64
	bytes   int
	entries map[cacheKey]*cacheEntry
	lru     *list.List
}

func newResponseCache(maxEntries, maxBytes int) *responseCache {
	return &responseCache{
		maxEntries: maxEntries,
		maxBytes:   maxBytes,
		entries:    make(map[cacheKey]*cacheEntry),
		lru:        list.New(),
	}
}

func (c *responseCache) generation() uint64 {
	c.mu.Lock()
	g := c.gen
	c.mu.Unlock()
	return g
}

func (c *responseCache) clearLocked() {
	clear(c.entries)
	c.lru.Init()
	c.bytes = 0
}

func (c *responseCache) get(gen uint64, key cacheKey, now time.Time) (wire []byte, age uint32, maxTTL uint32, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gen != gen {
		return nil, 0, 0, false
	}
	e, found := c.entries[key]
	if !found {
		return nil, 0, 0, false
	}
	if !now.Before(e.expiresAt) {
		c.removeLocked(e)
		return nil, 0, 0, false
	}
	c.lru.MoveToFront(e.elem)
	elapsed := now.Sub(e.storedAt)
	if elapsed < 0 {
		elapsed = 0
	}
	age = uint32(elapsed / time.Second)
	out := make([]byte, len(e.wire))
	copy(out, e.wire)
	return out, age, e.ttl, true
}

func (c *responseCache) put(gen uint64, tbl *table, current func() *table, key cacheKey, wire []byte, ttl uint32, now time.Time) {
	size := len(wire) + len(key.name)
	if ttl == 0 || size > c.maxBytes {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gen != gen || current() != tbl {
		return
	}
	if old, found := c.entries[key]; found {
		c.removeLocked(old)
	}
	cp := make([]byte, len(wire))
	copy(cp, wire)
	e := &cacheEntry{
		key:       key,
		wire:      cp,
		storedAt:  now,
		expiresAt: now.Add(time.Duration(ttl) * time.Second),
		ttl:       ttl,
		size:      size,
	}
	e.elem = c.lru.PushFront(e)
	c.entries[key] = e
	c.bytes += e.size
	for len(c.entries) > c.maxEntries || c.bytes > c.maxBytes {
		back := c.lru.Back()
		if back == nil {
			break
		}
		c.removeLocked(back.Value.(*cacheEntry))
	}
}

func (c *responseCache) removeLocked(e *cacheEntry) {
	c.lru.Remove(e.elem)
	delete(c.entries, e.key)
	c.bytes -= e.size
}
