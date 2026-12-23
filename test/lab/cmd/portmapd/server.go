package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/diag"
)

const (
	maxDatagram = 1100
	maxHTTPBody = 16 << 10
	httpTimeout = 3 * time.Second
	maxMappings = 16
)

type config struct {
	mode         string
	listen       netip.Addr
	external     netip.Addr
	eventsPath   string
	lease        uint32
	externalPort uint16
	httpPort     uint16
}

func (config) String() string             { return diag.Redacted }
func (config) GoString() string           { return diag.Redacted }
func (config) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (config) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

type options struct {
	pcpPort          uint16
	ssdpPort         uint16
	disableMulticast bool
	now              func() time.Time
}

type mappingKey struct {
	internalIP   netip.Addr
	internalPort uint16
}

type mapping struct {
	extPort      uint16
	internalIP   netip.Addr
	internalPort uint16
	nonce        [12]byte
	lease        uint32
	expiresAt    time.Time
}

func (mapping) String() string             { return diag.Redacted }
func (mapping) GoString() string           { return diag.Redacted }
func (mapping) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (mapping) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

type store struct {
	mu      sync.Mutex
	entries map[mappingKey]mapping
}

func (st *store) ensureLocked() {
	if st.entries == nil {
		st.entries = make(map[mappingKey]mapping, maxMappings)
	}
}

type upsertStatus uint8

const (
	upsertAdded upsertStatus = iota
	upsertRenewed
	upsertNonceMismatch
	upsertFull
	upsertConflict
)

// upsertInternal inserts or renews a mapping keyed by (ip, port). When
// checkNonce is true, renewing an existing entry requires a matching nonce.
func (st *store) upsertInternal(ip netip.Addr, port, defaultExt, suggestedExt uint16, nonce [12]byte, checkNonce bool, lease uint32, now time.Time) (mapping, upsertStatus) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.ensureLocked()
	key := mappingKey{internalIP: ip, internalPort: port}
	if cur, ok := st.entries[key]; ok {
		if checkNonce && cur.nonce != nonce {
			return mapping{}, upsertNonceMismatch
		}
		ext := cur.extPort
		if suggestedExt != 0 {
			ext = suggestedExt
		}
		cur.extPort = ext
		cur.lease = lease
		cur.expiresAt = now.Add(time.Duration(lease) * time.Second)
		st.entries[key] = cur
		return cur, upsertRenewed
	}
	if len(st.entries) >= maxMappings {
		return mapping{}, upsertFull
	}
	m := mapping{
		extPort:      defaultExt,
		internalIP:   ip,
		internalPort: port,
		nonce:        nonce,
		lease:        lease,
		expiresAt:    now.Add(time.Duration(lease) * time.Second),
	}
	st.entries[key] = m
	return m, upsertAdded
}

func (st *store) deleteInternal(ip netip.Addr, port uint16, nonce [12]byte, checkNonce bool) (deleted mapping, found, nonceMismatch bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	key := mappingKey{internalIP: ip, internalPort: port}
	cur, ok := st.entries[key]
	if !ok {
		return mapping{}, false, false
	}
	if checkNonce && cur.nonce != nonce {
		return mapping{}, true, true
	}
	delete(st.entries, key)
	return cur, true, false
}

func (st *store) deleteAllForIP(ip netip.Addr) []mapping {
	st.mu.Lock()
	defer st.mu.Unlock()
	var removed []mapping
	for k, m := range st.entries {
		if k.internalIP == ip {
			removed = append(removed, m)
			delete(st.entries, k)
		}
	}
	return removed
}

func (st *store) findByExtPort(extPort uint16) (mapping, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	for _, m := range st.entries {
		if m.extPort == extPort {
			return m, true
		}
	}
	return mapping{}, false
}

func (st *store) upsertExternal(extPort uint16, ip netip.Addr, intPort uint16, lease uint32, now time.Time) upsertStatus {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.ensureLocked()
	for k, cur := range st.entries {
		if cur.extPort != extPort {
			continue
		}
		if cur.internalIP != ip || cur.internalPort != intPort {
			return upsertConflict
		}
		cur.lease = lease
		cur.expiresAt = now.Add(time.Duration(lease) * time.Second)
		st.entries[k] = cur
		return upsertRenewed
	}
	key := mappingKey{internalIP: ip, internalPort: intPort}
	if _, exists := st.entries[key]; !exists && len(st.entries) >= maxMappings {
		return upsertFull
	}
	st.entries[key] = mapping{
		extPort:      extPort,
		internalIP:   ip,
		internalPort: intPort,
		lease:        lease,
		expiresAt:    now.Add(time.Duration(lease) * time.Second),
	}
	return upsertAdded
}

// deleteExternal removes the entry at extPort if senderIP owns it.
// Returns UPnP error code 0 (success), 714 (not found), or 606 (unauthorized).
func (st *store) deleteExternal(extPort uint16, senderIP netip.Addr) (mapping, int) {
	st.mu.Lock()
	defer st.mu.Unlock()
	for k, cur := range st.entries {
		if cur.extPort != extPort {
			continue
		}
		if cur.internalIP != senderIP {
			return mapping{}, upnpErrNotAuthorized
		}
		delete(st.entries, k)
		return cur, 0
	}
	return mapping{}, upnpErrNoSuchEntry
}

type eventLog struct {
	mu sync.Mutex
	f  *os.File
}

func openEventLog(path string) (*eventLog, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- lab operator's own path
	if err != nil {
		return nil, errFailed
	}
	return &eventLog{f: f}, nil
}

func (e *eventLog) record(line string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, err := io.WriteString(e.f, line+"\n"); err != nil {
		return errFailed
	}
	if err := e.f.Sync(); err != nil {
		return errFailed
	}
	return nil
}

func (e *eventLog) close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.f == nil {
		return nil
	}
	err := e.f.Close()
	e.f = nil
	if err != nil {
		return errFailed
	}
	return nil
}

type server struct {
	cfg    config
	now    func() time.Time
	start  time.Time
	store  store
	events *eventLog

	udpSock    *net.UDPConn
	ssdpRecv   *net.UDPConn
	ssdpSend   *net.UDPConn
	httpListen net.Listener
	httpSrv    *http.Server
	location   string

	cancel context.CancelFunc
	done   chan struct{}
	wg     sync.WaitGroup

	errMu sync.Mutex
	err   error
}

func startServer(parent context.Context, cfg config, opts options) (*server, error) {
	nowFn := opts.now
	if nowFn == nil {
		nowFn = time.Now
	}
	ev, err := openEventLog(cfg.eventsPath)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	s := &server{
		cfg:    cfg,
		now:    nowFn,
		start:  nowFn(),
		events: ev,
		cancel: cancel,
		done:   make(chan struct{}),
	}
	if err := s.openSockets(opts); err != nil {
		s.closeSockets()
		cancel()
		_ = ev.close()
		return nil, errFailed
	}
	if err := s.events.record("ready " + cfg.mode); err != nil {
		s.closeSockets()
		cancel()
		_ = ev.close()
		return nil, errFailed
	}

	s.wg.Go(func() {
		select {
		case <-ctx.Done():
			s.shutdown()
		case <-s.done:
		}
	})
	if s.udpSock != nil {
		s.wg.Go(func() { s.serveUDP(ctx) })
	}
	if s.httpListen != nil {
		s.wg.Go(func() {
			if err := s.httpSrv.Serve(s.httpListen); err != nil && !errors.Is(err, http.ErrServerClosed) && ctx.Err() == nil {
				s.setErr(errFailed)
			}
		})
	}
	if s.ssdpRecv != nil {
		s.wg.Go(func() { s.serveSSDP(ctx) })
	}
	return s, nil
}

func (s *server) openSockets(opts options) error {
	switch s.cfg.mode {
	case "silent":
		return nil
	case "pcp", "natpmp", "refuse":
		laddr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(s.cfg.listen, opts.pcpPort))
		conn, err := net.ListenUDP("udp4", laddr)
		if err != nil {
			return errFailed
		}
		s.udpSock = conn
		return nil
	case "upnp":
		ln, err := net.Listen("tcp4", net.JoinHostPort(s.cfg.listen.String(), uint16Str(s.cfg.httpPort)))
		if err != nil {
			return errFailed
		}
		s.httpListen = ln
		s.location = fmt.Sprintf("http://%s/rootDesc.xml", s.httpAddr().String())
		s.httpSrv = &http.Server{
			Handler:           s.httpHandler(),
			ReadHeaderTimeout: httpTimeout,
			ReadTimeout:       httpTimeout,
			WriteTimeout:      httpTimeout,
			IdleTimeout:       httpTimeout,
		}
		if opts.disableMulticast {
			return nil
		}
		ssdpPort := opts.ssdpPort
		if ssdpPort == 0 {
			ssdpPort = defaultSSDPPort
		}
		iface, err := findInterfaceHolding(s.cfg.listen)
		if err != nil {
			return errFailed
		}
		maddr := &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: int(ssdpPort)}
		mconn, err := net.ListenMulticastUDP("udp4", iface, maddr)
		if err != nil {
			return errFailed
		}
		s.ssdpRecv = mconn
		// Send replies from <listen>:1900; fall back to another port on <listen>
		// when 1900 is already taken so the sender IP remains <listen>.
		sendConn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(s.cfg.listen, ssdpPort)))
		if err != nil {
			sendConn, err = net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(s.cfg.listen, 0)))
			if err != nil {
				return errFailed
			}
		}
		s.ssdpSend = sendConn
		return nil
	default:
		return errInvalidArgs
	}
}

func (s *server) shutdown() {
	if s.httpSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), httpTimeout)
		_ = s.httpSrv.Shutdown(ctx)
		cancel()
	}
	s.closeSockets()
}

func (s *server) closeSockets() {
	if s.udpSock != nil {
		_ = s.udpSock.Close()
	}
	if s.ssdpRecv != nil {
		_ = s.ssdpRecv.Close()
	}
	if s.ssdpSend != nil {
		_ = s.ssdpSend.Close()
	}
	if s.httpListen != nil {
		_ = s.httpListen.Close()
	}
}

func (s *server) wait() error {
	s.wg.Wait()
	close(s.done)
	s.cancel()
	s.closeSockets()
	evErr := s.events.close()
	s.errMu.Lock()
	runErr := s.err
	s.errMu.Unlock()
	if runErr != nil {
		return runErr
	}
	return evErr
}

func (s *server) setErr(err error) {
	s.errMu.Lock()
	if s.err == nil {
		s.err = err
	}
	s.errMu.Unlock()
}

func (s *server) udpAddr() netip.AddrPort {
	if s.udpSock == nil {
		return netip.AddrPort{}
	}
	a, ok := s.udpSock.LocalAddr().(*net.UDPAddr)
	if !ok {
		return netip.AddrPort{}
	}
	return a.AddrPort()
}

func (s *server) httpAddr() netip.AddrPort {
	if s.httpListen == nil {
		return netip.AddrPort{}
	}
	a, ok := s.httpListen.Addr().(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}
	}
	return a.AddrPort()
}

func (s *server) epoch() uint32 {
	d := s.now().Sub(s.start)
	if d <= 0 {
		return 0
	}
	secs := int64(d / time.Second)
	if secs > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(secs) // #nosec G115 -- range checked above
}

func (s *server) recordChange(kind string, m mapping) {
	var line string
	if kind == "delete" {
		line = fmt.Sprintf("delete %d %s %d", m.extPort, m.internalIP, m.internalPort)
	} else {
		line = fmt.Sprintf("%s %d %s %d %d", kind, m.extPort, m.internalIP, m.internalPort, m.lease)
	}
	if err := s.events.record(line); err != nil {
		s.setErr(errFailed)
	}
}

func (s *server) recordDeny() {
	if err := s.events.record("deny"); err != nil {
		s.setErr(errFailed)
	}
}

func (s *server) serveUDP(ctx context.Context) {
	buf := make([]byte, maxDatagram+1)
	for {
		n, from, err := s.udpSock.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n > maxDatagram || !from.Addr().Unmap().Is4() {
			continue
		}
		var resp []byte
		switch s.cfg.mode {
		case "pcp":
			resp = s.handlePCP(buf[:n], from.Addr().Unmap(), false)
		case "refuse":
			resp = s.handlePCP(buf[:n], from.Addr().Unmap(), true)
		case "natpmp":
			resp = s.handleNATPMP(buf[:n], from.Addr().Unmap())
		}
		if len(resp) > 0 {
			_, _ = s.udpSock.WriteToUDPAddrPort(resp, from)
		}
	}
}

func findInterfaceHolding(target netip.Addr) (*net.Interface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, errFailed
	}
	for i := range ifaces {
		addrs, err := ifaces[i].Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipNet.IP)
			if ok && addr.Unmap() == target {
				return &ifaces[i], nil
			}
		}
	}
	return nil, errFailed
}

func uint16Str(v uint16) string {
	var buf [5]byte
	i := len(buf)
	if v == 0 {
		return "0"
	}
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}
