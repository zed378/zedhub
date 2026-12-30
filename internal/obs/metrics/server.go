package metrics

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

// ErrListen reports an address that is not loopback or not available. It never
// holds the configured value (AB-21).
var ErrListen = errors.New("metrics: listener unavailable or not a loopback address")

const (
	// Limits of the listener (P4-08 section 19, initial values).
	maxConnections = 4
	requestTimeout = 5 * time.Second
	maxHeaderBytes = 4 << 10 // net/http adds 4 KiB of its own.

	contentType = "text/plain; version=0.0.4; charset=utf-8"
)

// Server answers GET /metrics on a loopback address only, because the answer
// needs no login (ADR-221).
type Server struct {
	ln   net.Listener
	http *http.Server
}

// ParseListen accepts a loopback address with a port.
func ParseListen(s string) (netip.AddrPort, error) {
	addr, err := netip.ParseAddrPort(s)
	if err != nil || !addr.Addr().IsLoopback() || addr.Addr().Zone() != "" || addr.Port() == 0 {
		return netip.AddrPort{}, ErrListen
	}
	return addr, nil
}

// Listen opens the listener. The optional refresh copies values into the
// registry before each answer, and must not block.
func Listen(ctx context.Context, addr netip.AddrPort, r *Registry, refresh func()) (*Server, error) {
	if r == nil || !addr.Addr().IsLoopback() {
		return nil, ErrListen
	}
	var config net.ListenConfig
	ln, err := config.Listen(ctx, "tcp", addr.String())
	if err != nil {
		return nil, ErrListen
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		if refresh != nil {
			refresh()
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(r.Text())
	})
	s := &http.Server{
		Handler: mux, ReadTimeout: requestTimeout, ReadHeaderTimeout: requestTimeout, WriteTimeout: requestTimeout,
		MaxHeaderBytes: maxHeaderBytes, ErrorLog: log.New(io.Discard, "", 0), // Its lines hold addresses.
	}
	// An idle collector would otherwise keep one of the few connections.
	s.SetKeepAlivesEnabled(false)
	return &Server{ln: &limitedListener{Listener: ln, slots: make(chan struct{}, maxConnections), done: make(chan struct{})}, http: s}, nil
}

// Addr is the bound address.
func (s *Server) Addr() net.Addr { return s.ln.Addr() }

// Run serves until ctx ends. It cuts open answers off, so that a slow collector
// cannot delay the shutdown of the process.
func (s *Server) Run(ctx context.Context) error {
	stop := context.AfterFunc(ctx, func() { _ = s.http.Close() })
	defer stop()
	defer func() { _ = s.Close() }()
	if err := s.http.Serve(s.ln); ctx.Err() == nil && !errors.Is(err, http.ErrServerClosed) {
		return ErrListen
	}
	return nil
}

// Close releases a listener that never ran.
func (s *Server) Close() error { return errors.Join(s.http.Close(), s.ln.Close()) }

// limitedListener accepts the next connection only when a slot is free.
type limitedListener struct {
	net.Listener
	slots chan struct{}
	once  sync.Once
	done  chan struct{}
}

func (l *limitedListener) Accept() (net.Conn, error) {
	select {
	case l.slots <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	conn, err := l.Listener.Accept()
	if err != nil {
		<-l.slots
		return nil, err
	}
	return &limitedConn{Conn: conn, release: sync.OnceFunc(func() { <-l.slots })}, nil
}

func (l *limitedListener) Close() error {
	var err error
	l.once.Do(func() {
		close(l.done)
		err = l.Listener.Close()
	})
	return err
}

type limitedConn struct {
	net.Conn
	release func()
}

func (c *limitedConn) Close() error {
	defer c.release()
	return c.Conn.Close()
}
