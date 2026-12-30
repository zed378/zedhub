//go:build linux || windows || darwin

package localapi

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sync"
	"time"
)

type Handler interface {
	Handle(context.Context, Request) (Response, error)
}

type HandlerFunc func(context.Context, Request) (Response, error)

func (f HandlerFunc) Handle(ctx context.Context, req Request) (Response, error) { return f(ctx, req) }

type Config struct {
	Path              string
	OperatorGroup     string
	MaxConnections    int
	ReadDeadline      time.Duration
	OperationDeadline time.Duration
	Logger            *slog.Logger
}

// Server answers local requests over the protected transport of the platform: a
// Unix socket (ADR-044) or a named pipe (ADR-218).
type Server struct {
	transport
	cfg          Config
	handler      Handler
	listener     net.Listener
	sem          chan struct{}
	conns        sync.WaitGroup
	connMu       sync.Mutex
	active       map[net.Conn]struct{}
	stopping     bool
	serveCancel  context.CancelFunc
	serveStarted bool
	acceptDone   chan struct{}
	closeOnce    sync.Once
	closed       chan struct{}
}

func NewServer(cfg Config, handler Handler) (*Server, error) {
	if handler == nil {
		return nil, errors.New("localapi: nil handler")
	}
	if cfg.Path == "" {
		cfg.Path = DefaultPath
	}
	if cfg.MaxConnections == 0 {
		cfg.MaxConnections = 16
	}
	if cfg.MaxConnections < 1 || cfg.MaxConnections > 1024 {
		return nil, errors.New("localapi: invalid connection limit")
	}
	if cfg.ReadDeadline == 0 {
		cfg.ReadDeadline = 5 * time.Second
	}
	if cfg.OperationDeadline == 0 {
		cfg.OperationDeadline = 60 * time.Second
	}
	if cfg.ReadDeadline <= 0 || cfg.OperationDeadline <= 0 {
		return nil, errors.New("localapi: invalid deadline")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	t, err := newTransport(cfg.OperatorGroup)
	if err != nil {
		return nil, err
	}
	return &Server{
		cfg: cfg, handler: handler, transport: t,
		sem: make(chan struct{}, cfg.MaxConnections), active: make(map[net.Conn]struct{}),
		acceptDone: make(chan struct{}), closed: make(chan struct{}),
	}, nil
}

// Listen opens the protected transport.
func (s *Server) Listen() error {
	s.connMu.Lock()
	stopping := s.stopping
	s.connMu.Unlock()
	if stopping {
		return errors.New("localapi: server is stopping")
	}
	return s.bind()
}

// Serve accepts clients until ctx ends or Close is called, and returns only
// after every connection handler has finished.
func (s *Server) Serve(ctx context.Context) error {
	if s.listener == nil {
		if err := s.Listen(); err != nil {
			return err
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	s.connMu.Lock()
	if s.serveStarted {
		s.connMu.Unlock()
		cancel()
		return errors.New("localapi: server already serving")
	}
	s.serveStarted = true
	s.serveCancel = cancel
	s.connMu.Unlock()
	stop := context.AfterFunc(ctx, func() { _ = s.Close() })
	defer func() {
		stop()
		cancel()
		close(s.acceptDone)
		s.conns.Wait()
	}()
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			select {
			case <-s.closed:
				return nil
			default:
			}
			if transientAccept(err) {
				select {
				case <-ctx.Done():
					return nil
				case <-time.After(100 * time.Millisecond):
					continue
				}
			}
			return errors.New("localapi: accept failed")
		}
		select {
		case s.sem <- struct{}{}:
			s.connMu.Lock()
			if s.stopping {
				s.connMu.Unlock()
				<-s.sem
				_ = conn.Close()
				continue
			}
			s.active[conn] = struct{}{}
			s.conns.Add(1)
			s.connMu.Unlock()
			go func() {
				defer s.conns.Done()
				s.handle(ctx, conn)
			}()
		default:
			_ = conn.Close()
		}
	}
}

var errHandlerPanic = errors.New("localapi: handler panicked")

// dispatch turns a handler panic into a failed request, so that one local
// request cannot end the daemon and its tunnel (PG-49). The panic value is
// dropped because it can contain the request payload (AB-21).
func (s *Server) dispatch(ctx context.Context, req Request) (resp Response, err error) {
	defer func() {
		if recover() != nil {
			resp, err = Response{}, errHandlerPanic
			s.cfg.Logger.Error("local operation panicked", "event", "local_handler_panic")
		}
	}()
	return s.handler.Handle(ctx, req)
}

func (s *Server) handle(parent context.Context, conn net.Conn) {
	defer func() {
		_ = conn.Close()
		s.connMu.Lock()
		delete(s.active, conn)
		s.connMu.Unlock()
		<-s.sem
	}()
	if !s.authorized(conn) {
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(s.cfg.ReadDeadline))
	frame, err := ReadFrame(conn, MaxRequestBytes)
	defer clear(frame)
	if err != nil {
		return
	}
	req, err := DecodeRequest(frame)
	// AB-21: dispatch needs only the decoded payload, never the original frame.
	clear(frame)
	defer clear(req.Payload)
	if err != nil {
		resp := ErrorResponse("INVALID_ARGUMENT", "invalid request")
		if b, e := EncodeResponse(resp); e == nil {
			_ = conn.SetWriteDeadline(time.Now().Add(s.cfg.ReadDeadline))
			_ = WriteFrame(conn, b, MaxResponseBytes)
		}
		return
	}
	ctx, cancel := context.WithTimeout(parent, s.cfg.OperationDeadline)
	defer cancel()
	resp, err := s.dispatch(ctx, req)
	clear(req.Payload)
	if err != nil {
		resp = ErrorResponse("INTERNAL", "local operation failed")
	}
	b, err := EncodeResponse(resp)
	if err == nil {
		_ = conn.SetWriteDeadline(time.Now().Add(s.cfg.ReadDeadline))
		_ = WriteFrame(conn, b, MaxResponseBytes)
	}
}

// Shutdown closes the listener and drains handlers until ctx expires. The
// caller must provide a deadline so a stuck local client cannot hold shutdown.
func (s *Server) Shutdown(ctx context.Context) error {
	if ctx == nil {
		return errors.New("localapi: shutdown context is required")
	}
	if _, ok := ctx.Deadline(); !ok {
		return errors.New("localapi: shutdown deadline is required")
	}
	s.connMu.Lock()
	s.stopping = true
	cancel := s.serveCancel
	started := s.serveStarted
	s.connMu.Unlock()
	if cancel != nil {
		cancel()
	}
	closeErr := s.closeListener()
	if !started {
		return closeErr
	}
	select {
	case <-s.acceptDone:
	case <-ctx.Done():
		s.closeActiveConnections()
		return ctx.Err()
	}
	drained := make(chan struct{})
	go func() {
		s.conns.Wait()
		close(drained)
	}()
	select {
	case <-drained:
		return closeErr
	case <-ctx.Done():
		s.closeActiveConnections()
		return ctx.Err()
	}
}

func (s *Server) closeActiveConnections() {
	s.connMu.Lock()
	connections := make([]net.Conn, 0, len(s.active))
	for conn := range s.active {
		connections = append(connections, conn)
	}
	s.connMu.Unlock()
	for _, conn := range connections {
		_ = conn.Close()
	}
}

// Close stops the listener.
func (s *Server) Close() error {
	s.connMu.Lock()
	s.stopping = true
	cancel := s.serveCancel
	s.connMu.Unlock()
	if cancel != nil {
		cancel()
	}
	return s.closeListener()
}

func (s *Server) closeListener() error {
	var err error
	s.closeOnce.Do(func() {
		close(s.closed)
		if s.listener != nil {
			err = s.unbind()
		}
	})
	return err
}
