package relayclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"strconv"
	"time"

	"github.com/zed378/zedhub/internal/agent/bypass"
	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/relayproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

type dialedConn struct {
	raw  net.Conn
	conn *tls.Conn
	ekm  [relayproto.RelayEKMSize]byte
}

func (d *dialedConn) close() {
	clear(d.ekm[:])
	if d.conn != nil {
		_ = d.conn.Close()
	} else if d.raw != nil {
		_ = d.raw.Close()
	}
}

type dialParams struct {
	entry       *controlv1.RelayEntry
	rootCAs     *x509.CertPool
	proxy       *control.ProxyConfig
	dialTimeout time.Duration
	dialer      func(ctx context.Context, network, addr string) (net.Conn, error)
	onConn      func(raw net.Conn) bool
}

// dialRelay opens a TLS 1.3 connection to entry with ALPN "zedhub-relay/1" and
// exports the EKM used to bind the node proof to this session (SC-P205-02,
// SC-P205-03, ADR-176, ADR-177).
//
// When proxy is non-nil, egress uses control.DialHTTPConnect against
// entry.Hostname:<tcp_port> with zero fallback to direct TCP (ADR-050, ADR-081,
// AB-10). Without a proxy, entry.Hostname is tried first and then any validated
// literal in entry.Addresses.
func dialRelay(ctx context.Context, p dialParams) (*dialedConn, error) {
	if err := controlproto.ValidateRelayEntry(p.entry); err != nil {
		return nil, ErrInvalidRelayEntry
	}
	dialTimeout := p.dialTimeout
	if dialTimeout <= 0 {
		dialTimeout = defaultDialTimeout
	}
	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()

	port := strconv.Itoa(int(p.entry.TcpPort))
	var (
		rawConn net.Conn
		err     error
	)
	if p.proxy != nil {
		// Spec §11 / AB-10: always CONNECT to entry.Hostname; never call p.dialer
		// or fall back to direct TCP on any proxy error.
		target := net.JoinHostPort(p.entry.Hostname, port)
		rawConn, err = control.DialHTTPConnect(dialCtx, p.proxy, target)
		if err != nil {
			return nil, ErrProxyFailed
		}
	} else {
		dialFn := p.dialer
		if dialFn == nil {
			dialFn = bypass.Dialer(dialTimeout).DialContext
		}
		rawConn, err = dialDirect(dialCtx, dialFn, p.entry, port)
		if err != nil {
			return nil, ErrDialFailed
		}
	}
	if p.onConn != nil && !p.onConn(rawConn) {
		_ = rawConn.Close()
		return nil, ErrDialFailed
	}

	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		ServerName:         p.entry.TlsServerName,
		RootCAs:            p.rootCAs,
		NextProtos:         []string{relayproto.RelayALPN},
		InsecureSkipVerify: false,
		VerifyConnection: func(cs tls.ConnectionState) error {
			// crypto/tls sets HandshakeComplete only after VerifyConnection returns nil;
			// ExportRelayEKM enforces HandshakeComplete immediately after HandshakeContext.
			if cs.Version != tls.VersionTLS13 || cs.NegotiatedProtocol != relayproto.RelayALPN {
				return ErrTLSFailed
			}
			return nil
		},
	}

	tlsConn := tls.Client(rawConn, tlsCfg)
	if err := tlsConn.HandshakeContext(dialCtx); err != nil {
		_ = rawConn.Close()
		return nil, ErrTLSFailed
	}

	cs := tlsConn.ConnectionState()
	ekm, err := relayproto.ExportRelayEKM(cs)
	if err != nil {
		clear(ekm[:])
		_ = tlsConn.Close()
		return nil, ErrTLSFailed
	}

	return &dialedConn{
		raw:  rawConn,
		conn: tlsConn,
		ekm:  ekm,
	}, nil
}

func dialDirect(
	ctx context.Context,
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
	entry *controlv1.RelayEntry,
	port string,
) (net.Conn, error) {
	conn, err := dialFn(ctx, "tcp", net.JoinHostPort(entry.Hostname, port))
	if err == nil {
		return conn, nil
	}
	if ctx.Err() != nil {
		return nil, err
	}
	for _, addr := range entry.Addresses {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		conn, err = dialFn(ctx, "tcp", net.JoinHostPort(addr, port))
		if err == nil {
			return conn, nil
		}
	}
	return nil, err
}
