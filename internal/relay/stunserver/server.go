// Package stunserver runs the stateless, bounded RFC 8489 STUN Binding
// responder for zedhub-relay (P2-01, ADR-039, SG-03).
package stunserver

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/zed378/zedhub/internal/stun"
)

const (
	// DefaultWorkers caps reader/responder goroutines per Server
	// (P2-01 section 07, initial value, SG-03).
	DefaultWorkers = 4
	// ReceiveBufferBytes holds one maximum STUN request plus one byte to detect
	// oversized datagrams without large allocation (P2-01 section 05, initial value, SG-03).
	ReceiveBufferBytes = stun.MaxMessageBytes + 1
	// ResponseBufferBytes holds the largest RFC 8489 IPv6 Binding Success
	// Response with FINGERPRINT (P2-01 section 13, initial value, SG-03).
	ResponseBufferBytes = 52
	// ShutdownTimeout bounds shutdown after context cancellation
	// (P2-01 section 07, initial value, SG-03, ADR-121).
	ShutdownTimeout = 5 * time.Second
	// WriteDeadline bounds each UDP reply send (P2-01 section 05, initial value, SG-03).
	WriteDeadline = 100 * time.Millisecond
	// tempErrorBackoff prevents busy-spinning on temporary socket read errors
	// (initial value, SG-03).
	tempErrorBackoff = 5 * time.Millisecond
	// maxTempErrorBackoff caps exponential backoff for repeated temporary read
	// errors (initial value, SG-03).
	maxTempErrorBackoff = 100 * time.Millisecond
)

var (
	// ErrInvalidConfig reports invalid listener configuration without echoing
	// addresses or raw error text (AB-21).
	ErrInvalidConfig = errors.New("invalid stun server configuration")
	// ErrAlreadyStarted reports a second call to Run on the same Server.
	ErrAlreadyStarted = errors.New("stun server already started")
	// ErrServe reports a fatal socket failure without raw OS error text (AB-21).
	ErrServe = errors.New("stun server read failed")

	broadcastV4 = netip.AddrFrom4([4]byte{255, 255, 255, 255})
)

// Config configures a STUN Binding responder Server.
type Config struct {
	Addrs   []netip.AddrPort
	Workers int
	Now     func() time.Time
}

// Stats is a bounded snapshot of aggregate outcome counters (ADR-124, AB-21).
// No client address, port, or transaction ID is recorded.
type Stats struct {
	Served          uint64
	InvalidSource   uint64
	RateLimitSource uint64
	RateLimitGlobal uint64
	InvalidMessage  uint64
	WriteError      uint64
	ReadError       uint64
	Evictions       uint64
}

type udpSocket interface {
	ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error)
	WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error)
	SetWriteDeadline(t time.Time) error
	Close() error
	LocalAddr() net.Addr
}

// Server owns one UDP socket per configured address family and a fixed pool of
// at most DefaultWorkers goroutines.
type Server struct {
	sockets     []udpSocket
	workerCount []int
	listenAddrs []netip.AddrPort
	limiter     *RateLimiter

	started   atomic.Bool
	closing   atomic.Bool
	closeOnce sync.Once
	stopCh    chan struct{}

	fatalMu  sync.Mutex
	fatalErr error

	served          atomic.Uint64
	invalidSource   atomic.Uint64
	rateLimitSource atomic.Uint64
	rateLimitGlobal atomic.Uint64
	invalidMessage  atomic.Uint64
	writeError      atomic.Uint64
	readError       atomic.Uint64
}

// Open validates cfg and opens one explicit udp4 or udp6 socket per configured
// address (Q-P201-10). Production callers must specify ports 1..65535.
func Open(cfg Config) (*Server, error) {
	return open(cfg, false)
}

func open(cfg Config, allowZeroPort bool) (*Server, error) {
	if err := validateAddrs(cfg.Addrs, allowZeroPort); err != nil {
		return nil, err
	}
	workers := cfg.Workers
	if workers == 0 {
		workers = DefaultWorkers
	}
	if workers < len(cfg.Addrs) || workers > DefaultWorkers {
		return nil, ErrInvalidConfig
	}
	sockets := make([]udpSocket, 0, len(cfg.Addrs))
	for _, ap := range cfg.Addrs {
		network := "udp4"
		if ap.Addr().Is6() {
			network = "udp6"
		}
		conn, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(ap))
		if err != nil {
			for _, s := range sockets {
				_ = s.Close()
			}
			return nil, ErrInvalidConfig
		}
		sockets = append(sockets, conn)
	}
	return newServer(sockets, Config{Workers: workers, Now: cfg.Now}), nil
}

// FromConns constructs a Server taking ownership of already-bound UDP sockets
// (at most one per address family). It validates local addresses before
// accepting ownership.
func FromConns(conns []*net.UDPConn, cfg Config) (*Server, error) {
	if len(conns) < 1 || len(conns) > 2 {
		return nil, ErrInvalidConfig
	}
	addrs := make([]netip.AddrPort, 0, len(conns))
	sockets := make([]udpSocket, 0, len(conns))
	for _, c := range conns {
		if c == nil {
			return nil, ErrInvalidConfig
		}
		ua, ok := c.LocalAddr().(*net.UDPAddr)
		if !ok || ua == nil {
			return nil, ErrInvalidConfig
		}
		addrs = append(addrs, ua.AddrPort())
		sockets = append(sockets, c)
	}
	if err := validateAddrs(addrs, false); err != nil {
		return nil, err
	}
	workers := cfg.Workers
	if workers == 0 {
		workers = DefaultWorkers
	}
	if workers < len(sockets) || workers > DefaultWorkers {
		return nil, ErrInvalidConfig
	}
	return newServer(sockets, Config{Workers: workers, Now: cfg.Now}), nil
}

func newServer(sockets []udpSocket, cfg Config) *Server {
	workers := cfg.Workers
	if workers == 0 {
		workers = DefaultWorkers
	}
	listenAddrs := make([]netip.AddrPort, len(sockets))
	for i, s := range sockets {
		if ua, ok := s.LocalAddr().(*net.UDPAddr); ok && ua != nil {
			listenAddrs[i] = ua.AddrPort()
		}
	}
	return &Server{
		sockets:     sockets,
		workerCount: splitWorkers(len(sockets), workers),
		listenAddrs: listenAddrs,
		limiter:     NewRateLimiter(cfg.Now),
		stopCh:      make(chan struct{}),
	}
}

func validateAddrs(addrs []netip.AddrPort, allowZeroPort bool) error {
	if len(addrs) < 1 || len(addrs) > 2 {
		return ErrInvalidConfig
	}
	var hasV4, hasV6 bool
	for _, ap := range addrs {
		if !ap.IsValid() || (!allowZeroPort && ap.Port() == 0) {
			return ErrInvalidConfig
		}
		a := ap.Addr()
		if a.Is4In6() || a.Zone() != "" || a.IsMulticast() || a == broadcastV4 {
			return ErrInvalidConfig
		}
		if a.Is4() {
			if hasV4 {
				return ErrInvalidConfig
			}
			hasV4 = true
		} else if a.Is6() {
			if hasV6 {
				return ErrInvalidConfig
			}
			hasV6 = true
		} else {
			return ErrInvalidConfig
		}
	}
	return nil
}

func splitWorkers(numSockets, total int) []int {
	counts := make([]int, numSockets)
	base := total / numSockets
	rem := total % numSockets
	for i := range counts {
		counts[i] = base
		if i < rem {
			counts[i]++
		}
	}
	return counts
}

// ListenAddrs returns a copy of the bound local socket addresses.
func (s *Server) ListenAddrs() []netip.AddrPort {
	out := make([]netip.AddrPort, len(s.listenAddrs))
	copy(out, s.listenAddrs)
	return out
}

// Stats returns a point-in-time snapshot of aggregate outcome counters.
func (s *Server) Stats() Stats {
	return Stats{
		Served:          s.served.Load(),
		InvalidSource:   s.invalidSource.Load(),
		RateLimitSource: s.rateLimitSource.Load(),
		RateLimitGlobal: s.rateLimitGlobal.Load(),
		InvalidMessage:  s.invalidMessage.Load(),
		WriteError:      s.writeError.Load(),
		ReadError:       s.readError.Load(),
		Evictions:       s.limiter.Evictions(),
	}
}

// Close closes all owned sockets so Run returns promptly.
func (s *Server) Close() error {
	s.stopAll()
	return nil
}

func (s *Server) stopAll() {
	s.closeOnce.Do(func() {
		s.closing.Store(true)
		close(s.stopCh)
		for _, sock := range s.sockets {
			_ = sock.Close()
		}
	})
}

func (s *Server) setFatalErr(err error) {
	s.fatalMu.Lock()
	if s.fatalErr == nil {
		s.fatalErr = err
	}
	s.fatalMu.Unlock()
}

// Run serves STUN Binding requests until ctx is canceled or a socket closes.
// It returns only after all worker goroutines have exited.
func (s *Server) Run(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if !s.started.CompareAndSwap(false, true) {
		return ErrAlreadyStarted
	}
	closeDone := make(chan struct{})
	stopCancel := context.AfterFunc(ctx, func() {
		s.stopAll()
		close(closeDone)
	})
	defer func() {
		s.stopAll()
		if !stopCancel() {
			<-closeDone
		}
	}()

	if ctx.Err() != nil {
		s.stopAll()
		return nil
	}

	var wg sync.WaitGroup
	for i, sock := range s.sockets {
		for range s.workerCount[i] {
			wg.Add(1)
			go func(conn udpSocket) {
				defer wg.Done()
				s.serveSocket(ctx, conn)
			}(sock)
		}
	}
	wg.Wait()

	s.fatalMu.Lock()
	defer s.fatalMu.Unlock()
	return s.fatalErr
}

func (s *Server) serveSocket(ctx context.Context, conn udpSocket) {
	var recvBuf [ReceiveBufferBytes]byte
	var respBuf [ResponseBufferBytes]byte
	var backoff time.Duration

	for {
		n, src, err := conn.ReadFromUDPAddrPort(recvBuf[:])
		oversize := false
		if err != nil {
			if isOversizeReadError(err) {
				oversize = true
			} else if errors.Is(err, net.ErrClosed) || s.closing.Load() || ctx.Err() != nil {
				s.stopAll()
				return
			} else if isTemporaryReadError(err) {
				s.readError.Add(1)
				if backoff == 0 {
					backoff = tempErrorBackoff
				} else {
					backoff = min(backoff*2, maxTempErrorBackoff)
				}
				if !s.sleepBackoff(backoff) {
					return
				}
				continue
			} else {
				s.readError.Add(1)
				s.setFatalErr(ErrServe)
				s.stopAll()
				return
			}
		} else {
			backoff = 0
		}

		// On Windows, WSAEMSGSIZE may return before ReadFromUDPAddrPort populates
		// src. Still apply limits when src is present, and always drop as invalid
		// message rather than misclassifying an oversize datagram as invalid source.
		if oversize {
			if norm, ok := normalizeAndValidateSource(src); ok {
				switch s.limiter.Allow(norm.Addr()) {
				case AllowSourceLimited:
					s.rateLimitSource.Add(1)
					continue
				case AllowGlobalLimited:
					s.rateLimitGlobal.Add(1)
					continue
				}
			}
			s.invalidMessage.Add(1)
			continue
		}

		// Step 1: validate observed source (reject zone, then unmap v4-in-v6).
		src, ok := normalizeAndValidateSource(src)
		if !ok {
			s.invalidSource.Add(1)
			continue
		}

		// Step 2: enforce per-source then global rate limit before parsing.
		switch s.limiter.Allow(src.Addr()) {
		case AllowSourceLimited:
			s.rateLimitSource.Add(1)
			continue
		case AllowGlobalLimited:
			s.rateLimitGlobal.Add(1)
			continue
		}

		// Step 3: reject oversized or malformed requests silently (AB-07).
		if n == 0 || n > stun.MaxMessageBytes {
			s.invalidMessage.Add(1)
			continue
		}
		req, err := stun.ParseRequest(recvBuf[:n])
		if err != nil {
			s.invalidMessage.Add(1)
			continue
		}

		// Step 4: encode fixed-size response with observed unmapped source.
		resp, err := stun.AppendResponse(respBuf[:0], req.ID, src, req.Fingerprint)
		if err != nil {
			s.invalidSource.Add(1)
			continue
		}

		// Step 5: reply with bounded write deadline.
		_ = conn.SetWriteDeadline(time.Now().Add(WriteDeadline))
		written, err := conn.WriteToUDPAddrPort(resp, src)
		if err != nil || written != len(resp) {
			s.writeError.Add(1)
			continue
		}
		s.served.Add(1)
	}
}

func (s *Server) sleepBackoff(d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-s.stopCh:
		return false
	case <-timer.C:
		return true
	}
}

func normalizeAndValidateSource(ap netip.AddrPort) (netip.AddrPort, bool) {
	if !ap.IsValid() || ap.Port() == 0 {
		return netip.AddrPort{}, false
	}
	a := ap.Addr()
	if a.Zone() != "" {
		return netip.AddrPort{}, false
	}
	if a.Is4In6() {
		a = a.Unmap()
		ap = netip.AddrPortFrom(a, ap.Port())
	}
	if a.IsUnspecified() || a.IsMulticast() || a == broadcastV4 {
		return netip.AddrPort{}, false
	}
	return ap, true
}

type temporaryError interface {
	Temporary() bool
}

func isTemporaryReadError(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	var te temporaryError
	if errors.As(err, &te) && te.Temporary() {
		return true
	}
	return errors.Is(err, syscall.EINTR) ||
		errors.Is(err, syscall.EAGAIN) ||
		errors.Is(err, syscall.EWOULDBLOCK) ||
		errors.Is(err, syscall.ECONNRESET) ||
		isPlatformTempReadError(err)
}
