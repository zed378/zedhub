package forward

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/relayproto"
	"github.com/zed378/zedhub/internal/relaytoken"
)

var (
	// ErrInvalidConfig reports invalid server configuration without leaking
	// addresses, certificate details, or raw OS error text (AB-21).
	ErrInvalidConfig = errors.New("forward: invalid relay server configuration")
	// ErrAlreadyStarted reports a second call to Run on the same Server.
	ErrAlreadyStarted = errors.New("forward: relay server already started")
	// ErrInvalidCertificate reports an unusable or mismatched TLS certificate/key pair.
	ErrInvalidCertificate = errors.New("forward: invalid TLS certificate")

	broadcastV4 = netip.AddrFrom4([4]byte{255, 255, 255, 255})
)

// Initial values for the wait after a failed accept.
const (
	acceptBackoffMin = 5 * time.Millisecond
	acceptBackoffMax = time.Second
)

// Config configures a TCP/TLS 1.3 relay forwarding Server (P2-05 section 13).
// Provide either Listener or Addrs (never both).
type Config struct {
	Listener net.Listener
	Addrs    []netip.AddrPort
	TLSCert  tls.Certificate
	RelayID  string
	Verifier *relaytoken.Verifier
	Now      func() time.Time
	MonoNow  func() time.Time
	OnEvent  func(Event)
}

// Server owns TCP listeners, the atomic TLS certificate, the session router,
// rate limiters, the periodic revocation sweep, and every connection goroutine.
type Server struct {
	listeners   []net.Listener
	listenAddrs []netip.AddrPort
	relayID     string
	verifier    *relaytoken.Verifier
	now         func() time.Time
	monoNow     func() time.Time
	onEvent     func(Event)
	lim         limits

	cert             atomic.Pointer[tls.Certificate]
	tlsCfg           *tls.Config
	metrics          metrics
	limiter          *limiter
	router           *router
	globalQueueBytes atomic.Int64

	started   atomic.Bool
	closing   atomic.Bool
	closeOnce sync.Once
	stopCh    chan struct{}

	activeMu    sync.Mutex
	activeConns map[*relayConn]struct{}

	wg sync.WaitGroup
}

// Open validates cfg, binds explicit TCP listeners when cfg.Listener is nil,
// and prepares the TLS 1.3 relay forwarding server.
func Open(cfg Config) (*Server, error) {
	return openWithLimits(cfg, defaultLimits(), false)
}

func openWithLimits(cfg Config, lim limits, allowZeroPort bool) (*Server, error) {
	if cfg.Verifier == nil {
		return nil, ErrInvalidConfig
	}
	if err := controlproto.ValidateCanonicalUUID(cfg.RelayID); err != nil {
		return nil, ErrInvalidConfig
	}
	if cfg.Listener != nil && len(cfg.Addrs) > 0 {
		return nil, ErrInvalidConfig
	}
	if cfg.Listener == nil && len(cfg.Addrs) == 0 {
		return nil, ErrInvalidConfig
	}

	cert, err := validateTLSCert(cfg.TLSCert)
	if err != nil {
		return nil, ErrInvalidCertificate
	}

	var listeners []net.Listener
	var listenAddrs []netip.AddrPort
	if cfg.Listener != nil {
		listeners = []net.Listener{cfg.Listener}
		if ta, ok := cfg.Listener.Addr().(*net.TCPAddr); ok && ta != nil {
			listenAddrs = []netip.AddrPort{ta.AddrPort()}
		}
	} else {
		if err := validateListenAddrs(cfg.Addrs, allowZeroPort); err != nil {
			return nil, err
		}
		for _, ap := range cfg.Addrs {
			network := "tcp4"
			if ap.Addr().Is6() {
				network = "tcp6"
			}
			ln, lerr := net.Listen(network, ap.String())
			if lerr != nil {
				for _, opened := range listeners {
					_ = opened.Close()
				}
				return nil, ErrInvalidConfig
			}
			listeners = append(listeners, ln)
			if ta, ok := ln.Addr().(*net.TCPAddr); ok && ta != nil {
				listenAddrs = append(listenAddrs, ta.AddrPort())
			}
		}
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	monoFn := cfg.MonoNow
	if monoFn == nil {
		monoFn = nowFn
	}

	s := &Server{
		listeners:   listeners,
		listenAddrs: listenAddrs,
		relayID:     cfg.RelayID,
		verifier:    cfg.Verifier,
		now:         nowFn,
		monoNow:     monoFn,
		onEvent:     cfg.OnEvent,
		lim:         lim,
		limiter:     newLimiter(monoFn, lim),
		stopCh:      make(chan struct{}),
		activeConns: make(map[*relayConn]struct{}),
	}
	s.cert.Store(cert)
	s.router = newRouter(cfg.Verifier, monoFn, &s.metrics, lim)
	s.tlsCfg = &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		NextProtos:             []string{relayproto.RelayALPN},
		ClientAuth:             tls.NoClientCert,
		SessionTicketsDisabled: true,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return s.cert.Load(), nil
		},
	}
	s.emit(EventListen, "none", false)
	return s, nil
}

// Addrs returns a copy of the bound TCP listener addresses.
func (s *Server) Addrs() []netip.AddrPort {
	out := make([]netip.AddrPort, len(s.listenAddrs))
	copy(out, s.listenAddrs)
	return out
}

// Stats returns a bounded snapshot of aggregate relay counters and gauges.
func (s *Server) Stats() Stats {
	return s.metrics.snapshot()
}

// ReloadTLS validates cert and atomically swaps the certificate served to new
// TLS handshakes without affecting already-open connections (OD-P205-01, ADR-177).
func (s *Server) ReloadTLS(cert tls.Certificate) error {
	validated, err := validateTLSCert(cert)
	if err != nil {
		s.emit(EventTLSReload, "tls", true)
		return ErrInvalidCertificate
	}
	s.cert.Store(validated)
	s.emit(EventTLSReload, "none", false)
	return nil
}

// OnStateUpdate immediately sweeps all open pairs against Verifier.Revoked and
// monotonic Admission.Deadline (ADR-166, SC-P205-07).
func (s *Server) OnStateUpdate() {
	s.router.sweep()
}

// Run starts the accept loops and periodic revocation sweep, blocking until
// ctx is canceled or Close is called. All owned goroutines are joined before
// Run returns.
func (s *Server) Run(ctx context.Context) error {
	if !s.started.CompareAndSwap(false, true) {
		return ErrAlreadyStarted
	}
	if ctx == nil {
		ctx = context.Background()
	}

	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-ctx.Done():
			_ = s.Close()
		case <-s.stopCh:
		}
	}()

	s.wg.Add(1)
	go s.sweepLoop()

	for _, ln := range s.listeners {
		s.wg.Add(1)
		go s.acceptLoop(ln)
	}

	<-s.stopCh
	s.waitForShutdown()
	<-watchDone

	var err error
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	s.emit(EventShutdown, shutdownReason(err), err != nil)
	return err
}

// Close stops accepting new connections, signals active connections with
// best-effort CLOSE(shutdown), force-closes any stalled sockets after
// CloseWriteDeadline so shutdown completes within WriteDeadline, and waits
// for all owned goroutines to exit.
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		s.closing.Store(true)
		close(s.stopCh)
		for _, ln := range s.listeners {
			_ = ln.Close()
		}
		conns := s.snapshotAllConns()
		for _, c := range conns {
			c.requestClose(relayproto.CloseReasonShutdown)
		}
	})
	if s.started.Load() {
		s.waitForShutdown()
	}
	return nil
}

func (s *Server) waitForShutdown() {
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()

	// Allow graceful CLOSE(shutdown) up to CloseWriteDeadline (< WriteDeadline),
	// then force-close remaining sockets so blocked peers never stall shutdown.
	timer := time.NewTimer(s.lim.closeWriteDeadline)
	defer timer.Stop()
	select {
	case <-done:
		return
	case <-timer.C:
		for _, c := range s.snapshotAllConns() {
			c.closeSocket()
		}
	}

	// Hard outer wait bounded by remaining shutdown grace.
	grace := s.lim.shutdownGrace - s.lim.closeWriteDeadline
	if grace < 100*time.Millisecond {
		grace = 100 * time.Millisecond
	}
	outer := time.NewTimer(grace)
	defer outer.Stop()
	select {
	case <-done:
	case <-outer.C:
	}
}

func (s *Server) sweepLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(s.lim.revocationSweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			s.router.sweep()
		}
	}
}

func (s *Server) acceptLoop(ln net.Listener) {
	defer s.wg.Done()
	backoff := acceptBackoffMin
	for {
		raw, err := ln.Accept()
		if err != nil {
			if s.closing.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			// Running out of file descriptors is temporary. Wait and try again;
			// a listener that stops here would leave the relay up but deaf.
			timer := time.NewTimer(backoff)
			select {
			case <-timer.C:
			case <-s.stopCh:
				timer.Stop()
				return
			}
			backoff = min(2*backoff, acceptBackoffMax)
			continue
		}
		backoff = acceptBackoffMin
		if s.closing.Load() {
			_ = raw.Close()
			continue
		}

		peerIP := peerAddrIP(raw.RemoteAddr())
		// Pre-TLS rate and concurrency gates run before any peer-input allocation (section 13.7).
		if !s.limiter.allowTLSHandshake(peerIP) {
			s.metrics.rejectedRate.Add(1)
			_ = raw.Close()
			continue
		}
		releaseHS, ok := s.limiter.acquireHandshakeSlot(peerIP)
		if !ok {
			s.metrics.rejectedCapacity.Add(1)
			_ = raw.Close()
			continue
		}

		s.wg.Add(1)
		go s.handleConn(raw, peerIP, releaseHS)
	}
}

func (s *Server) handleConn(raw net.Conn, peerIP netip.Addr, releaseHS func()) {
	defer s.wg.Done()

	hsDeadline := time.Now().Add(s.lim.handshakeDeadline)
	_ = raw.SetDeadline(hsDeadline)

	tlsConn := tls.Server(raw, s.tlsCfg)
	rc := newRelayConn(s, raw, tlsConn, peerIP)
	if !s.trackConn(rc) {
		releaseHS()
		rc.closeSocket()
		return
	}
	defer s.untrackConn(rc)

	if err := tlsConn.Handshake(); err != nil {
		releaseHS()
		s.metrics.rejectedTLS.Add(1)
		rc.closeSocket()
		return
	}
	cs := tlsConn.ConnectionState()
	// Enforce TLS 1.3, exact ALPN, and fresh non-resumed ephemeral session.
	if !cs.HandshakeComplete || cs.Version != tls.VersionTLS13 || cs.NegotiatedProtocol != relayproto.RelayALPN || cs.DidResume {
		releaseHS()
		s.metrics.rejectedTLS.Add(1)
		rc.closeSocket()
		return
	}

	rc.runPreAuthAndActive(hsDeadline, releaseHS)
}

func (s *Server) trackConn(c *relayConn) bool {
	s.activeMu.Lock()
	defer s.activeMu.Unlock()
	if s.closing.Load() {
		return false
	}
	s.activeConns[c] = struct{}{}
	return true
}

func (s *Server) untrackConn(c *relayConn) {
	s.activeMu.Lock()
	delete(s.activeConns, c)
	s.activeMu.Unlock()
}

func (s *Server) snapshotAllConns() []*relayConn {
	s.activeMu.Lock()
	defer s.activeMu.Unlock()
	out := make([]*relayConn, 0, len(s.activeConns))
	for c := range s.activeConns {
		out = append(out, c)
	}
	return out
}

func (s *Server) emit(code EventCode, reason string, failed bool) {
	if s.onEvent == nil {
		return
	}
	s.onEvent(Event{
		Code:   code,
		Reason: sanitizeEventReason(reason),
		Failed: failed,
	})
}

func shutdownReason(err error) string {
	switch {
	case err == nil:
		return "none"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	default:
		return "failure"
	}
}

func peerAddrIP(addr net.Addr) netip.Addr {
	if ta, ok := addr.(*net.TCPAddr); ok && ta != nil {
		return ta.AddrPort().Addr()
	}
	return netip.Addr{}
}

func validateTLSCert(cert tls.Certificate) (*tls.Certificate, error) {
	if len(cert.Certificate) == 0 || len(cert.Certificate[0]) == 0 || cert.PrivateKey == nil {
		return nil, ErrInvalidCertificate
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, ErrInvalidCertificate
	}
	signer, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, ErrInvalidCertificate
	}
	eq, ok := leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !eq.Equal(signer.Public()) {
		return nil, ErrInvalidCertificate
	}
	// Copy certificate slice header so caller mutations cannot affect live handshakes.
	chain := make([][]byte, len(cert.Certificate))
	copy(chain, cert.Certificate)
	cp := cert
	cp.Certificate = chain
	cp.Leaf = leaf
	return &cp, nil
}

func validateListenAddrs(addrs []netip.AddrPort, allowZeroPort bool) error {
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
