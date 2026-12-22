//go:build linux

package localapi

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os/user"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const defaultSocketPath = "/run/zedhub/agent.sock"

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

type Server struct {
	cfg          Config
	handler      Handler
	groupGID     uint32
	listener     *net.UnixListener
	dirFD        int
	lockFD       int
	bound        unix.Stat_t
	sem          chan struct{}
	conns        sync.WaitGroup
	connMu       sync.Mutex
	active       map[*net.UnixConn]struct{}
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
		cfg.Path = defaultSocketPath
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
	var gid uint32
	if cfg.OperatorGroup != "" {
		g, err := user.LookupGroup(cfg.OperatorGroup)
		if err != nil {
			return nil, errors.New("localapi: operator group lookup failed")
		}
		parsed, err := strconv.ParseUint(g.Gid, 10, 32)
		if err != nil || parsed == 0 {
			return nil, errors.New("localapi: invalid operator group")
		}
		gid = uint32(parsed)
	}
	return &Server{
		cfg: cfg, handler: handler, groupGID: gid,
		sem: make(chan struct{}, cfg.MaxConnections), active: make(map[*net.UnixConn]struct{}),
		acceptDone: make(chan struct{}), closed: make(chan struct{}),
	}, nil
}

// Listen creates the protected Unix socket in the ADR-059 order: verified
// directory descriptors, a lifetime lock, removal of only a root-owned stale
// socket, bind, no-follow ownership and mode changes, then a recheck.
func (s *Server) Listen() (err error) {
	s.connMu.Lock()
	stopping := s.stopping
	s.connMu.Unlock()
	if stopping {
		return errors.New("localapi: server is stopping")
	}
	dir, name := filepath.Dir(s.cfg.Path), filepath.Base(s.cfg.Path)
	dirFD, err := openSocketDirectory(dir, s.groupGID)
	if err != nil {
		return err
	}
	lockFD := -1
	var ln *net.UnixListener
	defer func() {
		if err != nil {
			if ln != nil {
				_ = ln.Close()
			}
			if lockFD >= 0 {
				_ = unix.Close(lockFD)
			}
			_ = unix.Close(dirFD)
		}
	}()
	lockFD, err = unix.Openat(dirFD, name+".lock", unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return errors.New("localapi: open socket lock")
	}
	var st unix.Stat_t
	if unix.Fstat(lockFD, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0o7777 != 0o600 || st.Uid != 0 {
		return errors.New("localapi: unsafe socket lock")
	}
	if unix.Flock(lockFD, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return errors.New("localapi: socket already locked")
	}
	switch statErr := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); {
	case statErr == nil:
		if st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Uid != 0 {
			return errors.New("localapi: existing socket path is unsafe")
		}
		if unix.Unlinkat(dirFD, name, 0) != nil {
			return errors.New("localapi: remove stale socket")
		}
	case !errors.Is(statErr, unix.ENOENT):
		return errors.New("localapi: inspect socket path")
	}

	oldUmask := unix.Umask(0o077)
	ln, err = net.ListenUnix("unix", &net.UnixAddr{Name: s.cfg.Path, Net: "unix"})
	unix.Umask(oldUmask)
	if err != nil {
		return errors.New("localapi: bind socket")
	}
	// Removal is by bound inode in Close, never by name alone (ADR-059).
	ln.SetUnlinkOnClose(false)
	var created unix.Stat_t
	if unix.Fstatat(dirFD, name, &created, unix.AT_SYMLINK_NOFOLLOW) != nil || created.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return errors.New("localapi: socket verification failed")
	}
	mode := uint32(0o600)
	if s.groupGID != 0 {
		mode = 0o660
	}
	if unix.Fchownat(dirFD, name, 0, int(s.groupGID), unix.AT_SYMLINK_NOFOLLOW) != nil {
		return errors.New("localapi: set socket owner")
	}
	if unix.Fchmodat(dirFD, name, mode, unix.AT_SYMLINK_NOFOLLOW) != nil {
		return errors.New("localapi: set socket mode")
	}
	var final unix.Stat_t
	if unix.Fstatat(dirFD, name, &final, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		final.Dev != created.Dev || final.Ino != created.Ino || final.Mode&unix.S_IFMT != unix.S_IFSOCK ||
		final.Mode&0o7777 != mode || final.Uid != 0 || final.Gid != s.groupGID {
		return errors.New("localapi: socket verification failed")
	}
	s.listener, s.dirFD, s.lockFD, s.bound = ln, dirFD, lockFD, final
	return nil
}

// openSocketDirectory opens the parent and the socket directory without
// following links and requires root ownership with no group or other write.
func openSocketDirectory(dir string, gid uint32) (int, error) {
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	parentFD, err := unix.Open(filepath.Dir(dir), flags, 0)
	if err != nil {
		return -1, errors.New("localapi: open socket parent directory")
	}
	defer func() { _ = unix.Close(parentFD) }()
	if err := verifyDirectory(parentFD); err != nil {
		return -1, err
	}
	base := filepath.Base(dir)
	created := false
	switch err := unix.Mkdirat(parentFD, base, 0o700); {
	case err == nil:
		created = true
	case !errors.Is(err, unix.EEXIST):
		return -1, errors.New("localapi: create socket directory")
	}
	fd, err := unix.Openat(parentFD, base, flags, 0)
	if err != nil {
		return -1, errors.New("localapi: open socket directory")
	}
	// A directory this call created is opened to the operator group for
	// traversal only (P1-11 section 11); an existing one is never changed.
	if created && gid != 0 {
		if unix.Fchown(fd, 0, int(gid)) != nil || unix.Fchmod(fd, 0o750) != nil {
			_ = unix.Close(fd)
			return -1, errors.New("localapi: set socket directory access")
		}
	}
	if err := verifyDirectory(fd); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func verifyDirectory(fd int) error {
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&0o022 != 0 || st.Uid != 0 {
		return errors.New("localapi: unsafe socket directory")
	}
	return nil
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
		conn, err := s.listener.AcceptUnix()
		if err != nil {
			select {
			case <-s.closed:
				return nil
			default:
			}
			if errors.Is(err, unix.ECONNABORTED) || errors.Is(err, unix.EMFILE) || errors.Is(err, unix.ENFILE) {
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

func (s *Server) handle(parent context.Context, conn *net.UnixConn) {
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
		if errors.Is(err, ErrUnsupported) {
			resp = ErrorResponse("UNIMPLEMENTED", "operation is not implemented")
		}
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

func (s *Server) authorized(conn *net.UnixConn) bool {
	var cred *unix.Ucred
	raw, err := conn.SyscallConn()
	if err != nil {
		s.logDenial(-1, -1)
		return false
	}
	var credentialErr error
	err = raw.Control(func(fd uintptr) {
		cred, credentialErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})
	if err != nil || credentialErr != nil || cred == nil || cred.Pid <= 0 {
		if cred == nil {
			s.logDenial(-1, -1)
		} else {
			s.logDenial(int64(cred.Uid), int64(cred.Gid))
		}
		return false
	}
	if cred.Uid == 0 {
		return true
	}
	if s.groupGID == 0 {
		s.logDenial(int64(cred.Uid), int64(cred.Gid))
		return false
	}
	if cred.Gid == s.groupGID {
		return true
	}
	u, err := user.LookupId(strconv.FormatUint(uint64(cred.Uid), 10))
	if err != nil {
		s.logDenial(int64(cred.Uid), int64(cred.Gid))
		return false
	}
	groups, err := u.GroupIds()
	if err != nil {
		s.logDenial(int64(cred.Uid), int64(cred.Gid))
		return false
	}
	for _, g := range groups {
		if g == strconv.FormatUint(uint64(s.groupGID), 10) {
			return true
		}
	}
	s.logDenial(int64(cred.Uid), int64(cred.Gid))
	return false
}

func (s *Server) logDenial(uid, gid int64) {
	s.cfg.Logger.Warn("local socket access denied", "event", "DET-09", "uid", uid, "gid", gid)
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
	connections := make([]*net.UnixConn, 0, len(s.active))
	for conn := range s.active {
		connections = append(connections, conn)
	}
	s.connMu.Unlock()
	for _, conn := range connections {
		_ = conn.Close()
	}
}

// Close stops the listener and unlinks only the inode this server bound. The
// lock file stays, so a later daemon locks the same inode (ADR-059).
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
		if s.listener == nil {
			return
		}
		name := filepath.Base(s.cfg.Path)
		var st unix.Stat_t
		if unix.Fstatat(s.dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Dev == s.bound.Dev && st.Ino == s.bound.Ino {
			_ = unix.Unlinkat(s.dirFD, name, 0)
		}
		err = s.listener.Close()
		_ = unix.Close(s.lockFD)
		_ = unix.Close(s.dirFD)
	})
	return err
}
