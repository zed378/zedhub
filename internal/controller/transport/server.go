package transport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/relayproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	relayv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/relay/v1"
	"google.golang.org/grpc"
)

// relayFeedResponseTimeout is the 10 s exchange deadline of the relay state feed
// plus the time to write its status (initial value, P2-04 section 13.8).
const relayFeedResponseTimeout = 10*time.Second + finalWriteTimeout

// ServerConfig configures the controller's single HTTPS/HTTP/2 endpoint (ADR-039, ADR-049, ADR-084).
type ServerConfig struct {
	Certificates   []tls.Certificate
	GetCertificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)

	// OriginMTLS enables mutual TLS for the private cloudflared origin listener (ADR-049, ADR-084).
	OriginMTLS             bool
	OriginClientCAs        *x509.CertPool
	AllowedTunnelCIDRs     []netip.Prefix
	MandatoryTunnelPath    bool
	CloudflareOverwritesIP bool
	VerifyOriginClientCert func(*x509.Certificate) error
	SourceAttribution      SourceAttributionMode

	Admission        *AdmissionController
	Registry         *StreamRegistry
	ChallengeHandler ChallengeHandler
	NetmapStreamer   NetmapStreamer
	// RelayTokenIssuer handles protocol 1.1 token requests when set (ADR-164, ADR-167).
	RelayTokenIssuer RelayTokenIssuer
	// Disco handles protocol 1.1 disco keys and hints. Without it, keys are
	// refused and hints are dropped (ADR-173, ADR-175).
	Disco DiscoService
	// Routes stores advertised subnet routes from protocol 1.5 on. Without it every
	// advertisement is refused and the stream stays open (ADR-214). It stores exit
	// offers from protocol 1.6 on too (ADR-216).
	Routes RouteService
	// Paths keeps published home relays and candidates (ADR-180). Without it every
	// publication is refused and the stream stays open.
	Paths PathService
	// RelayFeed serves the relay state feed when set (ADR-166).
	RelayFeed   relayv1.RelayControlServiceServer
	RESTHandler http.Handler
	// ConsoleHandler serves the web console on every other path (ADR-215).
	// Without it these paths do not exist.
	ConsoleHandler http.Handler
	HealthCheck    func(context.Context) error
	// ErrorLogWriter receives fixed-category HTTP diagnostics; nil disables output (AB-21).
	ErrorLogWriter io.Writer
	// Now optionally overrides the clock used for per-stream rate windows.
	Now func() time.Time

	HandshakeDeadline time.Duration // Defaults to 15s (ADR-046)
	WriteDeadline     time.Duration // Defaults to 5s (ADR-046)
}

// Server hosts gRPC ControlService, /api/v1, /healthz, and the console on one TLS 1.3 HTTP/2 listener.
type Server struct {
	cfg        ServerConfig
	admission  *AdmissionController
	registry   *StreamRegistry
	tlsConfig  *tls.Config
	grpcServer *grpc.Server
	httpServer *http.Server

	hsMu       sync.Mutex
	hsReleases map[net.Conn]func()

	// Serve and Shutdown run on different goroutines and may start in either
	// order: stopCtx exists from construction, and lifeMu orders wg.Add before
	// the Wait in Shutdown.
	stopCtx context.Context
	stop    context.CancelFunc
	lifeMu  sync.Mutex
	stopped bool
	wg      sync.WaitGroup
}

// NewServer builds a fail-closed TLS 1.3 + HTTP/2 controller transport server.
func NewServer(cfg ServerConfig) (*Server, error) {
	if len(cfg.Certificates) == 0 && cfg.GetCertificate == nil {
		return nil, errors.New("controller transport: server certificate required")
	}
	if cfg.OriginMTLS && cfg.OriginClientCAs == nil {
		return nil, errors.New("controller transport: origin mTLS requires client CA pool")
	}
	if cfg.Admission == nil {
		cfg.Admission = NewAdmissionController(nil)
	}
	if cfg.Registry == nil {
		cfg.Registry = NewStreamRegistry(controlproto.MaxControllerStreams, cfg.Admission)
	}
	if cfg.HandshakeDeadline <= 0 {
		cfg.HandshakeDeadline = controlproto.AuthHandshakeDeadline
	}
	if cfg.WriteDeadline <= 0 {
		cfg.WriteDeadline = controlproto.StreamWriteDeadline
	}

	tlsCfg := &tls.Config{
		MinVersion:     tls.VersionTLS13,
		MaxVersion:     tls.VersionTLS13,
		NextProtos:     []string{"h2"},
		Certificates:   cfg.Certificates,
		GetCertificate: cfg.GetCertificate,
	}
	if cfg.OriginMTLS {
		tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
		tlsCfg.ClientCAs = cfg.OriginClientCAs
		if cfg.VerifyOriginClientCert != nil {
			verifyFn := cfg.VerifyOriginClientCert
			tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
				if len(cs.VerifiedChains) == 0 || len(cs.VerifiedChains[0]) == 0 {
					return errors.New("missing verified origin client certificate")
				}
				return verifyFn(cs.VerifiedChains[0][0])
			}
		}
	}

	grpcSrv := grpc.NewServer(
		grpc.ForceServerCodecV2(relayproto.Codec{}),
		grpc.MaxRecvMsgSize(controlproto.MaxControlMessageBytes),
		grpc.MaxSendMsgSize(controlproto.MaxControlMessageBytes),
	)
	svc := &controlService{
		admission:         cfg.Admission,
		registry:          cfg.Registry,
		challengeHandler:  cfg.ChallengeHandler,
		netmapStreamer:    cfg.NetmapStreamer,
		relayTokenIssuer:  cfg.RelayTokenIssuer,
		disco:             cfg.Disco,
		routes:            cfg.Routes,
		paths:             cfg.Paths,
		hints:             newHintLimiter(time.Now),
		handshakeDeadline: cfg.HandshakeDeadline,
		writeDeadline:     cfg.WriteDeadline,
		now:               cfg.Now,
	}
	controlv1.RegisterControlServiceServer(grpcSrv, svc)
	if cfg.RelayFeed != nil {
		relayv1.RegisterRelayControlServiceServer(grpcSrv, cfg.RelayFeed)
	}

	s := &Server{
		cfg:        cfg,
		admission:  cfg.Admission,
		registry:   cfg.Registry,
		tlsConfig:  tlsCfg,
		grpcServer: grpcSrv,
		hsReleases: make(map[net.Conn]func()),
	}
	s.stopCtx, s.stop = context.WithCancel(context.Background())

	protos := new(http.Protocols)
	protos.SetHTTP2(true)

	s.httpServer = &http.Server{
		Handler:           http.HandlerFunc(s.routeHTTP2),
		TLSConfig:         tlsCfg,
		Protocols:         protos,
		ReadHeaderTimeout: 10 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ConnState:         s.onConnState,
		ErrorLog:          newHTTPErrorLog(cfg.ErrorLogWriter),
		// AB-05: a peer that stops reading the socket itself also blocks the
		// frame that resets a stream, so the connection has to close.
		HTTP2: &http.HTTP2Config{WriteByteTimeout: cfg.WriteDeadline},
	}
	return s, nil
}

// AB-21/ADR-125: route implicit TLS/panic diagnostics to the controller's
// configured destination, replacing raw dependency text with one fixed category.
func newHTTPErrorLog(w io.Writer) *log.Logger {
	if w == nil {
		w = io.Discard
	}
	handler := slog.NewTextHandler(w, &slog.HandlerOptions{
		ReplaceAttr: func(groups []string, attr slog.Attr) slog.Attr {
			if len(groups) == 0 && attr.Key == slog.TimeKey {
				return slog.Time(slog.TimeKey, attr.Value.Time().UTC())
			}
			return attr
		},
	})
	return log.New(httpDiagnosticWriter{logger: slog.New(handler)}, "", 0)
}

type httpDiagnosticWriter struct {
	logger *slog.Logger
}

func (w httpDiagnosticWriter) Write(p []byte) (int, error) {
	w.logger.Error("controller event", "component", "zedhub-controller",
		"event", "transport_error", "outcome", "failure", "reason", "failure")
	return len(p), nil
}

// Serve accepts TLS 1.3 HTTP/2 connections on ln until ctx is canceled or ln closes.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	serveCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(s.stopCtx, cancel)()

	s.httpServer.BaseContext = func(net.Listener) context.Context {
		return serveCtx
	}

	admitLn := &admittingTLSListener{
		inner:  ln,
		server: s,
	}
	s.lifeMu.Lock()
	if s.stopped {
		s.lifeMu.Unlock()
		return admitLn.Close()
	}
	s.wg.Add(1)
	s.lifeMu.Unlock()
	go func() {
		defer s.wg.Done()
		<-serveCtx.Done()
		_ = admitLn.Close()
	}()

	err := s.httpServer.Serve(admitLn)
	cancel()
	s.wg.Wait()
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// Shutdown gracefully stops accepting connections, revokes active streams, and
// joins server goroutines within ctx.
func (s *Server) Shutdown(ctx context.Context) error {
	s.lifeMu.Lock()
	s.stopped = true
	s.lifeMu.Unlock()
	s.stop()
	s.registry.RevokeAll()
	err := s.httpServer.Shutdown(ctx)
	// Serve closes the same listener when its context ends; losing that race is not a failure.
	if errors.Is(err, net.ErrClosed) {
		err = nil
	}
	if err != nil {
		// A peer that stopped reading holds a response write past ctx, and
		// grpcServer.Stop would wait for it. Closing its connection ends it (AB-05).
		_ = s.httpServer.Close()
	}
	s.grpcServer.Stop()
	s.wg.Wait()
	return err
}

// Admission returns the server's ADR-060 admission controller.
func (s *Server) Admission() *AdmissionController {
	return s.admission
}

// Registry returns the server's active stream registry.
func (s *Server) Registry() *StreamRegistry {
	return s.registry
}

func (s *Server) onConnState(conn net.Conn, state http.ConnState) {
	if state != http.StateActive && state != http.StateClosed {
		return
	}
	s.hsMu.Lock()
	rel, ok := s.hsReleases[conn]
	if ok {
		delete(s.hsReleases, conn)
	}
	s.hsMu.Unlock()
	if ok && rel != nil {
		rel()
	}
}

func (s *Server) routeHTTP2(w http.ResponseWriter, r *http.Request) {
	if r.ProtoMajor != 2 || r.TLS == nil || r.TLS.Version != tls.VersionTLS13 {
		http.Error(w, "TLS 1.3 HTTP/2 required", http.StatusUpgradeRequired)
		return
	}
	ct := r.Header.Get("Content-Type")
	isGRPC := ct == "application/grpc" || strings.HasPrefix(ct, "application/grpc+") || strings.HasPrefix(ct, "application/grpc;")

	path := r.URL.Path
	switch {
	case strings.HasPrefix(path, "/zedhub.control.v1."),
		s.cfg.RelayFeed != nil && strings.HasPrefix(path, "/zedhub.relay.v1."):
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !isGRPC {
			http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
			return
		}
		src := resolveHTTPSource(r, s.cfg.SourceAttribution, s.cfg.OriginMTLS, s.cfg.MandatoryTunnelPath, s.cfg.CloudflareOverwritesIP)
		ctx, limiter := withResponseLimiter(withSourceInfo(r.Context(), src), w)
		defer limiter.finish()
		if strings.HasPrefix(path, "/zedhub.relay.v1.") {
			// Connect sets its own limits per message. A feed call is one short
			// exchange, so one limit covers it (AB-05).
			limitResponse(ctx, relayFeedResponseTimeout)
		}
		s.grpcServer.ServeHTTP(w, r.WithContext(ctx))

	case path == "/healthz":
		if isGRPC {
			http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if s.cfg.HealthCheck != nil {
			if err := s.cfg.HealthCheck(r.Context()); err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"status":"unavailable"}`))
				return
			}
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))

	case path == "/api/v1" || strings.HasPrefix(path, "/api/v1/"):
		if isGRPC {
			http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		r.Body = http.MaxBytesReader(w, r.Body, controlproto.MaxControlMessageBytes)
		if s.cfg.RESTHandler == nil {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"type":"urn:zedhub:problem:remote-management-disabled","title":"Remote management is disabled","status":403,"detail":"This controller has no configuration for remote management."}`))
			return
		}
		src := resolveHTTPSource(r, s.cfg.SourceAttribution, s.cfg.OriginMTLS, s.cfg.MandatoryTunnelPath, s.cfg.CloudflareOverwritesIP)
		s.cfg.RESTHandler.ServeHTTP(w, r.WithContext(withSourceInfo(r.Context(), src)))

	default:
		if isGRPC {
			http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
			return
		}
		if s.cfg.ConsoleHandler == nil {
			http.NotFound(w, r)
			return
		}
		s.cfg.ConsoleHandler.ServeHTTP(w, r)
	}
}

type admittingTLSListener struct {
	inner  net.Listener
	server *Server
}

func (l *admittingTLSListener) Accept() (net.Conn, error) {
	for {
		rawConn, err := l.inner.Accept()
		if err != nil {
			return nil, err
		}

		peerAddr, hasPeer := addrFromNetAddr(rawConn.RemoteAddr())

		// ADR-049 / ADR-084: restrict origin listener to allowed tunnel host/network before TLS.
		if len(l.server.cfg.AllowedTunnelCIDRs) > 0 {
			if !hasPeer || !addrInPrefixes(peerAddr, l.server.cfg.AllowedTunnelCIDRs) {
				_ = rawConn.Close()
				continue
			}
		}

		// ADR-060: only attribute TCP peer as agent source in DirectTCP mode;
		// cloudflared's socket IP is never an agent source identity.
		var tlsSrc netip.Addr
		var hasTLSSrc bool
		if l.server.cfg.SourceAttribution == SourceAttributionDirectTCP && hasPeer {
			tlsSrc = peerAddr
			hasTLSSrc = true
		}

		rel, err := l.server.admission.AcquireTLSHandshake(tlsSrc, hasTLSSrc)
		if err != nil {
			_ = rawConn.Close()
			continue
		}

		_ = rawConn.SetDeadline(time.Time{})
		tlsConn := tls.Server(rawConn, l.server.tlsConfig)
		l.server.hsMu.Lock()
		l.server.hsReleases[tlsConn] = rel
		l.server.hsMu.Unlock()
		return tlsConn, nil
	}
}

func (l *admittingTLSListener) Close() error {
	return l.inner.Close()
}

func (l *admittingTLSListener) Addr() net.Addr {
	return l.inner.Addr()
}

func addrInPrefixes(addr netip.Addr, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
