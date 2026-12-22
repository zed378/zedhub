package abuse

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	agentctl "github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestAB10_ControlTransport_NoTLS12OrPlaintextFallback(t *testing.T) {
	pki := newSyntheticPKI(t, "controller.test")
	auth := newMockAgentAuth(t, abCtrlNetUUID, abCtrlNodeUUID)

	runFailingAgentOnce := func(t *testing.T, url string) error {
		t.Helper()
		netmap := &mockAgentNetmap{}
		cli, err := agentctl.NewClient(agentctl.ClientConfig{
			ControllerURL: url,
			RootCAs:       pki.caPool,
			DialTimeout:   time.Second,
			Authenticator: auth,
			NetmapHandler: netmap,
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err = cli.DialAndRunOnce(ctx)
		if err == nil {
			t.Fatalf("expected fail-closed failure for %s, got nil", url)
		}
		return err
	}

	// (a) Plaintext HTTP/1.1 listener: must fail closed with tls.RecordHeaderError
	// and never deliver a request or application data to the plaintext handler (AB-10).
	plainLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = plainLn.Close() }()
	var plainMu sync.Mutex
	var plainConns []*handshakeSpyConn
	plainSpyLn := &spyListener{
		Listener: plainLn,
		onAccept: func(raw net.Conn) net.Conn {
			s := &handshakeSpyConn{Conn: raw}
			plainMu.Lock()
			plainConns = append(plainConns, s)
			plainMu.Unlock()
			return s
		},
	}
	var plainHandlerHits atomic.Int64
	plainSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			plainHandlerHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}),
		ReadHeaderTimeout: time.Second,
	}
	plainDone := make(chan struct{})
	go func() { defer close(plainDone); _ = plainSrv.Serve(plainSpyLn) }()
	defer func() { _ = plainSrv.Close(); <-plainDone }()
	plainErr := runFailingAgentOnce(t, "https://"+plainLn.Addr().String())
	_ = plainSrv.Close()
	<-plainDone

	var recErr tls.RecordHeaderError
	if !errors.As(plainErr, &recErr) || agentctl.AttemptCategory(plainErr) != "tls_error" {
		t.Fatalf("plaintext HTTP/1.1 listener did not return tls.RecordHeaderError: category=%q err=%v", agentctl.AttemptCategory(plainErr), plainErr)
	}
	if string(recErr.RecordHeader[:]) != "HTTP/" {
		t.Fatalf("unexpected plaintext RecordHeader %q, want %q", recErr.RecordHeader, "HTTP/")
	}
	if hits := plainHandlerHits.Load(); hits != 0 {
		t.Fatalf("plaintext HTTP/1.1 handler received %d request(s)", hits)
	}
	plainMu.Lock()
	acceptedPlain := append([]*handshakeSpyConn(nil), plainConns...)
	plainMu.Unlock()
	if len(acceptedPlain) == 0 {
		t.Fatal("plaintext listener did not accept connection; DNS failure is not evidence")
	}
	sawClientHello := false
	for _, s := range acceptedPlain {
		clientBytes, postFlight := s.snapshot()
		if len(clientBytes) >= 5 && clientBytes[0] == 0x16 && clientBytes[1] == 0x03 {
			sawClientHello = true
		}
		if bytes.Contains(clientBytes, []byte("PRI * HTTP/2.0")) {
			t.Fatal("agent sent plaintext HTTP/2 preface on plaintext listener")
		}
		if bytes.Contains(clientBytes, []byte("ControlService")) {
			t.Fatal("agent sent control RPC application data on plaintext listener")
		}
		if len(postFlight) != 0 {
			t.Fatalf("unexpected post-response client bytes on plaintext listener (%d bytes: %x)", len(postFlight), postFlight)
		}
	}
	if !sawClientHello {
		t.Fatal("plaintext listener did not receive ClientHello; plain connect failure is not evidence")
	}

	// AB-10: verify TLS rejection on both sides. For TLS 1.3 cert failures the
	// client rejects Certificate before draining the tail of the server's flight,
	// so closing its socket sends a TCP RST that can hide the 30-byte fatal alert
	// from tls.Server when the server's Read runs late under host load.
	// The gated cases force that order.
	for _, test := range []struct {
		name       string
		cert       tls.Certificate
		maxVersion uint16
		gated      bool
		rejected   func(error) bool // the exact client-side verification error
	}{
		{"tls12", pki.serverCert, tls.VersionTLS12, false, nil},
		{"expired", pki.expiredCert, tls.VersionTLS13, false, isError[x509.CertificateInvalidError]},
		{"expired_rst_on_unread_flight", pki.expiredCert, tls.VersionTLS13, true, isError[x509.CertificateInvalidError]},
		{"wronghost", pki.wrongHost, tls.VersionTLS13, false, isError[x509.HostnameError]},
		{"wronghost_rst_on_unread_flight", pki.wrongHost, tls.VersionTLS13, true, isError[x509.HostnameError]},
		{"untrusted", pki.untrusted, tls.VersionTLS13, false, isError[x509.UnknownAuthorityError]},
		{"untrusted_rst_on_unread_flight", pki.untrusted, tls.VersionTLS13, true, isError[x509.UnknownAuthorityError]},
	} {
		t.Run(test.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			var gate chan struct{}
			if test.gated {
				gate = make(chan struct{})
			}
			done := make(chan struct{})
			handshake := make(chan error, 1)
			var spy *handshakeSpyConn
			var spyMu sync.Mutex
			go func() {
				defer close(done)
				raw, err := ln.Accept()
				if err != nil {
					return
				}
				defer func() { _ = raw.Close() }()
				_ = raw.SetDeadline(time.Now().Add(2 * time.Second))
				s := &handshakeSpyConn{Conn: raw, gateAfterWrite: gate}
				spyMu.Lock()
				spy = s
				spyMu.Unlock()
				tc := tls.Server(s, &tls.Config{
					MinVersion: tls.VersionTLS12, MaxVersion: test.maxVersion,
					Certificates: []tls.Certificate{test.cert}, NextProtos: []string{"h2"},
				})
				handshake <- tc.Handshake()
			}()
			t.Cleanup(func() {
				if gate != nil {
					select {
					case <-gate:
					default:
						close(gate)
					}
				}
				_ = ln.Close()
				<-done
			})
			cliErr := runFailingAgentOnce(t, "https://"+ln.Addr().String())
			if gate != nil {
				close(gate)
			}
			_ = ln.Close()
			<-done

			if test.rejected != nil && (!test.rejected(cliErr) || agentctl.AttemptCategory(cliErr) != "tls_error") {
				t.Fatalf("client did not reject the certificate: category=%q err=%v", agentctl.AttemptCategory(cliErr), cliErr)
			}

			spyMu.Lock()
			s := spy
			spyMu.Unlock()
			if s == nil {
				t.Fatal("listener did not accept connection; DNS failure is not evidence")
			}
			clientBytes, postFlight := s.snapshot()
			if len(clientBytes) == 0 {
				t.Fatal("listener did not receive ClientHello; plain connect failure is not evidence")
			}
			if bytes.Contains(clientBytes, []byte("PRI * HTTP/2.0")) {
				t.Fatal("agent sent plaintext HTTP/2 preface on rejected connection")
			}
			if !isEmptyOrSingleTLSAlertRecord(postFlight) {
				t.Fatalf("unexpected post-flight client bytes (%d bytes: %x); expected at most one TLS alert record", len(postFlight), postFlight)
			}

			select {
			case err := <-handshake:
				if err == nil {
					t.Fatal("agent completed a forbidden TLS handshake")
				}
				var networkError net.Error
				if errors.As(err, &networkError) && networkError.Timeout() {
					t.Fatal("TLS handshake timed out instead of rejecting the peer")
				}
				if strings.Contains(err.Error(), "tls:") {
					return
				}
				// On TLS 1.3 cert rejection the client already proved the exact x509
				// error; allow only a connection reset when the client's unread-flight
				// RST hides the fatal alert record from tls.Server.
				if test.rejected != nil && isConnResetError(err) {
					return
				}
				t.Fatalf("connection failed without a TLS rejection: %v", err)
			default:
				t.Fatal("listener did not observe a TLS rejection; DNS failure is not evidence")
			}
		})
	}
}

func isError[T error](err error) bool {
	var target T
	return errors.As(err, &target)
}

type spyListener struct {
	net.Listener
	onAccept func(net.Conn) net.Conn
}

func (l *spyListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return l.onAccept(c), nil
}

type handshakeSpyConn struct {
	net.Conn
	gateAfterWrite chan struct{}

	wrote     atomic.Bool
	mu        sync.Mutex
	allRead   []byte
	postWrite []byte
}

func (c *handshakeSpyConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.wrote.Store(true)
	}
	return n, err
}

func (c *handshakeSpyConn) Read(p []byte) (int, error) {
	if c.gateAfterWrite != nil && c.wrote.Load() {
		<-c.gateAfterWrite
	}
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		c.allRead = append(c.allRead, p[:n]...)
		if c.wrote.Load() {
			c.postWrite = append(c.postWrite, p[:n]...)
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *handshakeSpyConn) snapshot() (all, postWrite []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.allRead...), append([]byte(nil), c.postWrite...)
}

func isConnResetError(err error) bool {
	if errors.Is(err, syscall.ECONNRESET) {
		return true
	}
	// On Windows, net returns WSAECONNRESET (10054), which does not match
	// Go's syscall.ECONNRESET sentinel in errors.Is.
	if runtime.GOOS == "windows" {
		var se syscall.Errno
		return errors.As(err, &se) && se == 10054
	}
	return false
}

func isEmptyOrSingleTLSAlertRecord(b []byte) bool {
	if len(b) == 0 {
		return true
	}
	// Go's TLS 1.3 client may emit a middlebox-compatibility ChangeCipherSpec
	// record (0x14 0x03 0x03 0x00 0x01 0x01) immediately before the fatal alert.
	if len(b) >= 6 && bytes.Equal(b[:6], []byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01}) {
		b = b[6:]
	}
	if len(b) < 5 {
		return false
	}
	// TLS 1.3 wraps fatal alerts inside a single ApplicationData (0x17) record
	// with legacy_record_version 0x0303; no second record or trailing bytes may follow.
	recLen := int(b[3])<<8 | int(b[4])
	return b[0] == 0x17 && b[1] == 0x03 && b[2] == 0x03 && recLen > 0 && 5+recLen == len(b)
}

// (c) Valid cert checks below.

func TestAB10_ControlTransport_VersionHelloNegotiationAndMismatch(t *testing.T) {
	pki := newSyntheticPKI(t, "controller.test")
	chal := newMockChallengeHandler(abCtrlNodeUUID)
	_, ln := startABServer(t, transport.ServerConfig{
		Certificates:     []tls.Certificate{pki.serverCert},
		ChallengeHandler: chal,
		NetmapStreamer:   &mockNetmapStreamer{},
	})
	_, client := dialABControlClient(t, ln.Addr().String(), pki.caPool, "controller.test")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Disjoint major version (2.0..2.1) rejected before challenge issuance.
	stBad, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = stBad.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Hello{
			Hello: &controlv1.VersionHelloRequest{MinimumMajor: 2, MaximumMajor: 2, MinimumMinor: 0, MaximumMinor: 1},
		},
	})
	if _, recvErr := stBad.Recv(); status.Code(recvErr) == codes.OK {
		t.Fatal("disjoint major version was accepted")
	}

	// Range excluding 1.0 and 1.1 (1.2..1.3) rejected under ADR-083 and ADR-167.
	stBadMinor, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = stBadMinor.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Hello{
			Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 2, MaximumMinor: 3},
		},
	})
	if _, recvErr := stBadMinor.Recv(); status.Code(recvErr) == codes.OK {
		t.Fatal("version range without a supported version was accepted")
	}

	// A range containing 1.0 and 1.1 selects the highest shared version (ADR-167).
	stOK, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := stOK.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Hello{
			Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 2},
		},
	}); err != nil {
		t.Fatal(err)
	}
	resp, err := stOK.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetHello().GetSelectedMajor() != 1 || resp.GetHello().GetSelectedMinor() != 1 {
		t.Fatalf("unexpected selected version: %+v", resp.GetHello())
	}
	_ = stOK.CloseSend()
}

func TestAB10_ControlTransport_HTTPConnectRejectsTLSInspectionAndFallback(t *testing.T) {
	pki := newSyntheticPKI(t, "controller.test")
	chal := newMockChallengeHandler(abCtrlNodeUUID)
	_, ctrlLn := startABServer(t, transport.ServerConfig{
		Certificates:     []tls.Certificate{pki.serverCert},
		ChallengeHandler: chal,
		NetmapStreamer:   &mockNetmapStreamer{},
	})

	// (a) TLS-inspection proxy intercepts CONNECT and terminates TLS with untrusted inspection CA.
	inspectLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = inspectLn.Close() }()
	go func() {
		for {
			c, aErr := inspectLn.Accept()
			if aErr != nil {
				return
			}
			go func(raw net.Conn) {
				defer func() { _ = raw.Close() }()
				br := bufio.NewReader(raw)
				for {
					line, rErr := br.ReadString('\n')
					if rErr != nil {
						return
					}
					if line == "\r\n" {
						break
					}
				}
				_, _ = raw.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
				tc := tls.Server(raw, &tls.Config{
					MinVersion:   tls.VersionTLS13,
					MaxVersion:   tls.VersionTLS13,
					Certificates: []tls.Certificate{pki.untrusted},
					NextProtos:   []string{"h2"},
				})
				_ = tc.Handshake()
			}(c)
		}
	}()

	auth := newMockAgentAuth(t, abCtrlNetUUID, abCtrlNodeUUID)
	inspectProxyCfg, err := agentctl.ParseProxyConfig([]byte(`{"url":"http://`+inspectLn.Addr().String()+`"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	cliInspect, err := agentctl.NewClient(agentctl.ClientConfig{
		ControllerURL: "https://controller.test:" + portOf(t, ctrlLn.Addr().String()),
		RootCAs:       pki.caPool,
		Proxy:         inspectProxyCfg,
		DialTimeout:   2 * time.Second,
		Authenticator: auth,
		NetmapHandler: &mockAgentNetmap{},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := cliInspect.DialAndRunOnce(ctx); err == nil {
		t.Fatal("agent trusted TLS-inspection proxy certificate")
	}

	// (b) Proxy 407 refusal fails closed with zero fallback to direct connection.
	refuseLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = refuseLn.Close() }()
	go func() {
		for {
			c, aErr := refuseLn.Accept()
			if aErr != nil {
				return
			}
			go func(raw net.Conn) {
				defer func() { _ = raw.Close() }()
				br := bufio.NewReader(raw)
				for {
					line, rErr := br.ReadString('\n')
					if rErr != nil || line == "\r\n" {
						break
					}
				}
				_, _ = raw.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"))
			}(c)
		}
	}()
	refuseProxyCfg, _ := agentctl.ParseProxyConfig([]byte(`{"url":"http://`+refuseLn.Addr().String()+`"}`), nil)
	cliRefuse, err := agentctl.NewClient(agentctl.ClientConfig{
		ControllerURL: "https://127.0.0.1:" + portOf(t, ctrlLn.Addr().String()),
		RootCAs:       pki.caPool,
		Proxy:         refuseProxyCfg,
		DialTimeout:   2 * time.Second,
		Authenticator: auth,
		NetmapHandler: &mockAgentNetmap{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := cliRefuse.DialAndRunOnce(ctx); err == nil {
		t.Fatal("agent fell back to direct connection after proxy 407")
	}

	// (c) Valid Basic-auth HTTP CONNECT proxy + valid end-to-end TLS 1.3 succeeds.
	creds, err := agentctl.NewBasicProxyCredentials("proxyuser", "proxypass123")
	if err != nil {
		t.Fatal(err)
	}
	var sawAuth atomic.Bool
	tunnelLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tunnelLn.Close() }()
	go func() {
		for {
			c, aErr := tunnelLn.Accept()
			if aErr != nil {
				return
			}
			go func(clientConn net.Conn) {
				defer func() { _ = clientConn.Close() }()
				br := bufio.NewReader(clientConn)
				var target string
				var hasAuth bool
				for i := 0; ; i++ {
					line, rErr := br.ReadString('\n')
					if rErr != nil {
						return
					}
					line = strings.TrimRight(line, "\r\n")
					if i == 0 {
						parts := strings.Split(line, " ")
						if len(parts) >= 2 && parts[0] == "CONNECT" {
							target = parts[1]
						}
					}
					if strings.HasPrefix(strings.ToLower(line), "proxy-authorization: basic ") {
						hasAuth = true
					}
					if line == "" {
						break
					}
				}
				if !hasAuth || target == "" {
					_, _ = clientConn.Write([]byte("HTTP/1.1 407 Proxy Auth Required\r\n\r\n"))
					return
				}
				sawAuth.Store(true)
				upstream, dErr := net.DialTimeout("tcp", ctrlLn.Addr().String(), 2*time.Second)
				if dErr != nil {
					_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
					return
				}
				defer func() { _ = upstream.Close() }()
				_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
				errCh := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(upstream, br); errCh <- struct{}{} }()
				go func() { _, _ = io.Copy(clientConn, upstream); errCh <- struct{}{} }()
				<-errCh
			}(c)
		}
	}()

	validProxyCfg, err := agentctl.ParseProxyConfig([]byte(`{"url":"http://`+tunnelLn.Addr().String()+`","credentialsFile":"/etc/zedhub/proxy.creds"}`), creds)
	if err != nil {
		t.Fatal(err)
	}
	snapCh := make(chan *controlv1.NetmapEnvelope, 1)
	runCtx, runCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer runCancel()
	cliOK, err := agentctl.NewClient(agentctl.ClientConfig{
		ControllerURL: "https://controller.test:" + portOf(t, ctrlLn.Addr().String()),
		RootCAs:       pki.caPool,
		Proxy:         validProxyCfg,
		DialTimeout:   2 * time.Second,
		Authenticator: auth,
		NetmapHandler: &mockAgentNetmap{ch: snapCh},
	})
	if err != nil {
		t.Fatal(err)
	}
	errCh := make(chan error, 1)
	go func() { errCh <- cliOK.DialAndRunOnce(runCtx) }()
	select {
	case env := <-snapCh:
		if env.GetSnapshot() == nil {
			t.Fatal("expected initial snapshot through HTTP CONNECT tunnel")
		}
	case err := <-errCh:
		t.Fatalf("HTTP CONNECT valid tunnel failed: %v", err)
	case <-runCtx.Done():
		t.Fatal("timed out waiting for snapshot over HTTP CONNECT")
	}
	runCancel()
	if err := <-errCh; err != nil && !errors.Is(err, context.Canceled) && status.Code(err) != codes.Canceled {
		t.Fatalf("unexpected tunnel shutdown err: %v", err)
	}
	if !sawAuth.Load() {
		t.Fatal("proxy did not receive Basic Proxy-Authorization header")
	}
}

func TestAB10_ControlTransport_OriginMTLSAndTrustedClientHeader(t *testing.T) {
	pki := newSyntheticPKI(t, "origin.internal")
	var observedSrc atomic.Value

	chal := &sourceCapturingChallengeHandler{
		inner: newMockChallengeHandler(abCtrlNodeUUID),
		onIssue: func(in transport.IssueChallengeInput) {
			if in.HasSource {
				observedSrc.Store(in.TrustedSource.String())
			} else {
				observedSrc.Store("none")
			}
		},
	}

	// Origin mTLS listener restricted to 127.0.0.1/32.
	_, originLn := startABServer(t, transport.ServerConfig{
		Certificates:           []tls.Certificate{pki.serverCert},
		OriginMTLS:             true,
		OriginClientCAs:        pki.caPool,
		AllowedTunnelCIDRs:     []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		MandatoryTunnelPath:    true,
		CloudflareOverwritesIP: true,
		SourceAttribution:      transport.SourceAttributionCloudflareMTLS,
		ChallengeHandler:       chal,
		NetmapStreamer:         &mockNetmapStreamer{},
	})

	// (a) Connection without dedicated cloudflared client cert fails closed.
	noCertClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS13,
				MaxVersion: tls.VersionTLS13,
				RootCAs:    pki.caPool,
				ServerName: "origin.internal",
				NextProtos: []string{"h2"},
			},
			ForceAttemptHTTP2: true,
		},
		Timeout: 2 * time.Second,
	}
	if _, err := noCertClient.Get("https://" + originLn.Addr().String() + "/healthz"); err == nil {
		t.Fatal("origin mTLS accepted connection without client cert")
	}

	// (a2) Connection from outside AllowedTunnelCIDRs fails before TLS handshake.
	_, blockedLn := startABServer(t, transport.ServerConfig{
		Certificates:       []tls.Certificate{pki.serverCert},
		OriginMTLS:         true,
		OriginClientCAs:    pki.caPool,
		AllowedTunnelCIDRs: []netip.Prefix{netip.MustParsePrefix("10.250.0.0/16")},
	})
	rawBlocked, err := net.DialTimeout("tcp", blockedLn.Addr().String(), time.Second)
	if err == nil {
		_ = rawBlocked.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		var b [1]byte
		if _, rErr := rawBlocked.Read(b[:]); rErr == nil {
			t.Fatal("non-tunnel CIDR connection was not closed")
		}
		_ = rawBlocked.Close()
	}

	// (b) When mandatory tunnel + overwrite is NOT satisfied, CF-Connecting-IP is ignored.
	var directSrc atomic.Value
	_, nonMandatoryLn := startABServer(t, transport.ServerConfig{
		Certificates:           []tls.Certificate{pki.serverCert},
		OriginMTLS:             true,
		OriginClientCAs:        pki.caPool,
		AllowedTunnelCIDRs:     []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		MandatoryTunnelPath:    false,
		CloudflareOverwritesIP: false,
		SourceAttribution:      transport.SourceAttributionCloudflareMTLS,
		ChallengeHandler: &sourceCapturingChallengeHandler{
			inner: newMockChallengeHandler(abCtrlNodeUUID),
			onIssue: func(in transport.IssueChallengeInput) {
				if in.HasSource {
					directSrc.Store(in.TrustedSource.String())
				} else {
					directSrc.Store("none")
				}
			},
		},
		NetmapStreamer: &mockNetmapStreamer{},
	})

	dialMTLS := func(addr string) controlv1.ControlServiceClient {
		cc, err := grpc.NewClient(
			"passthrough:///"+addr,
			grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
				MinVersion:   tls.VersionTLS13,
				MaxVersion:   tls.VersionTLS13,
				RootCAs:      pki.caPool,
				Certificates: []tls.Certificate{pki.clientCert},
				ServerName:   "origin.internal",
				NextProtos:   []string{"h2"},
			})),
			grpc.WithDefaultCallOptions(
				grpc.ForceCodecV2(controlproto.BoundedCodec{}),
				grpc.MaxCallRecvMsgSize(controlproto.MaxControlMessageBytes),
				grpc.MaxCallSendMsgSize(controlproto.MaxControlMessageBytes),
			),
		)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cc.Close() })
		return controlv1.NewControlServiceClient(cc)
	}

	sendSpoofedChallenge := func(c controlv1.ControlServiceClient, hdrIP string) {
		ctx, cancel := context.WithTimeout(metadata.NewOutgoingContext(context.Background(), metadata.Pairs("cf-connecting-ip", hdrIP)), 3*time.Second)
		defer cancel()
		st, err := c.Connect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_ = st.Send(&controlv1.AgentMessage{
			Payload: &controlv1.AgentMessage_Hello{
				Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 0},
			},
		})
		if _, err := st.Recv(); err != nil {
			t.Fatal(err)
		}
		_ = st.Send(&controlv1.AgentMessage{
			Payload: &controlv1.AgentMessage_ChallengeRequest{
				ChallengeRequest: &controlv1.IssueMachineChallengeRequest{
					MachinePublicKey: make([]byte, 32),
					Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
					NetworkId:        abCtrlNetUUID,
					NodeId:           abCtrlNodeUUID,
				},
			},
		})
		if _, err := st.Recv(); err != nil {
			t.Fatal(err)
		}
		_ = st.CloseSend()
	}

	sendSpoofedChallenge(dialMTLS(nonMandatoryLn.Addr().String()), "203.0.113.55")
	if got := directSrc.Load(); got != "none" {
		t.Fatalf("non-mandatory tunnel trusted spoofed CF-Connecting-IP = %v, want none", got)
	}

	// (c) Authenticated cloudflared mTLS + mandatory tunnel + overwrite trusts CF-Connecting-IP.
	sendSpoofedChallenge(dialMTLS(originLn.Addr().String()), "203.0.113.55")
	if got := observedSrc.Load(); got != "203.0.113.55" {
		t.Fatalf("mandatory origin mTLS CF-Connecting-IP = %v, want 203.0.113.55", got)
	}
}

func TestAB10_ControlStream_PreProofOrdering(t *testing.T) {
	pki := newSyntheticPKI(t, "controller.test")
	chal := newMockChallengeHandler(abCtrlNodeUUID)
	_, ln := startABServer(t, transport.ServerConfig{
		Certificates:     []tls.Certificate{pki.serverCert},
		ChallengeHandler: chal,
		NetmapStreamer:   &mockNetmapStreamer{},
	})
	_, client := dialABControlClient(t, ln.Addr().String(), pki.caPool, "controller.test")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Netmap request before proof -> closed.
	st1, _ := client.Connect(ctx)
	_ = st1.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_NetmapRequest{
			NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 0},
		},
	})
	if _, err := st1.Recv(); status.Code(err) == codes.OK {
		t.Fatal("netmap request before hello was accepted")
	}

	// Challenge before hello -> closed.
	st2, _ := client.Connect(ctx)
	_ = st2.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_ChallengeRequest{
			ChallengeRequest: &controlv1.IssueMachineChallengeRequest{
				MachinePublicKey: make([]byte, 32),
				Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
				NetworkId:        abCtrlNetUUID,
				NodeId:           abCtrlNodeUUID,
			},
		},
	})
	if _, err := st2.Recv(); status.Code(err) == codes.OK {
		t.Fatal("challenge before hello was accepted")
	}

	// Repeated challenge after hello+challenge -> closed.
	st3, _ := client.Connect(ctx)
	_ = st3.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Hello{
			Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 0},
		},
	})
	_, _ = st3.Recv()
	_ = st3.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_ChallengeRequest{
			ChallengeRequest: &controlv1.IssueMachineChallengeRequest{
				MachinePublicKey: make([]byte, 32),
				Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
				NetworkId:        abCtrlNetUUID,
				NodeId:           abCtrlNodeUUID,
			},
		},
	})
	_, _ = st3.Recv()
	_ = st3.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_ChallengeRequest{
			ChallengeRequest: &controlv1.IssueMachineChallengeRequest{
				MachinePublicKey: make([]byte, 32),
				Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
				NetworkId:        abCtrlNetUUID,
				NodeId:           abCtrlNodeUUID,
			},
		},
	})
	if _, err := st3.Recv(); status.Code(err) == codes.OK {
		t.Fatal("repeated challenge was accepted")
	}
}

func TestAB10_ControlStream_SecondHello(t *testing.T) {
	pki := newSyntheticPKI(t, "controller.test")
	_, ln := startABServer(t, transport.ServerConfig{
		Certificates:     []tls.Certificate{pki.serverCert},
		ChallengeHandler: newMockChallengeHandler(abCtrlNodeUUID),
		NetmapStreamer:   &mockNetmapStreamer{},
	})
	_, client := dialABControlClient(t, ln.Addr().String(), pki.caPool, "controller.test")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Second hello before proof closes stream.
	st, _ := client.Connect(ctx)
	_ = st.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Hello{
			Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 0},
		},
	})
	_, _ = st.Recv()
	_ = st.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Hello{
			Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 0},
		},
	})
	if _, err := st.Recv(); status.Code(err) == codes.OK {
		t.Fatal("second hello before proof was accepted")
	}

	// Second hello after authentication closes stream.
	auth := newMockAgentAuth(t, abCtrlNetUUID, abCtrlNodeUUID)
	stAuth, _ := client.Connect(ctx)
	authenticateRawStream(t, stAuth, auth)
	_ = stAuth.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_NetmapRequest{
			NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 0},
		},
	})
	if _, err := stAuth.Recv(); err != nil {
		t.Fatal(err)
	}
	_ = stAuth.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Hello{
			Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 0},
		},
	})
	if _, err := stAuth.Recv(); status.Code(err) == codes.OK {
		t.Fatal("second hello after authentication was accepted")
	}
}

func TestAB10_ControlStream_HandshakeDeadline(t *testing.T) {
	pki := newSyntheticPKI(t, "controller.test")
	_, ln := startABServer(t, transport.ServerConfig{
		Certificates:      []tls.Certificate{pki.serverCert},
		ChallengeHandler:  newMockChallengeHandler(abCtrlNodeUUID),
		NetmapStreamer:    &mockNetmapStreamer{},
		HandshakeDeadline: 200 * time.Millisecond,
	})
	_, client := dialABControlClient(t, ln.Addr().String(), pki.caPool, "controller.test")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// Send hello immediately, then wait past the 200ms deadline: receiving hello MUST NOT reset it!
	st, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Hello{
			Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 0},
		},
	})
	if _, err := st.Recv(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	_, err = st.Recv()
	if status.Code(err) != codes.DeadlineExceeded {
		t.Fatalf("expected DeadlineExceeded after non-resetting handshake deadline, got %v", err)
	}
}

type sourceCapturingChallengeHandler struct {
	inner   *mockChallengeHandler
	onIssue func(transport.IssueChallengeInput)
}

func (s *sourceCapturingChallengeHandler) IssueChallenge(ctx context.Context, in transport.IssueChallengeInput) (*controlv1.MachineChallenge, error) {
	if s.onIssue != nil {
		s.onIssue(in)
	}
	return s.inner.IssueChallenge(ctx, in)
}

func (s *sourceCapturingChallengeHandler) VerifyAndConsumeProof(ctx context.Context, in transport.VerifyProofInput, admit transport.ProofAdmissionGate) (*transport.AuthenticatedSession, error) {
	return s.inner.VerifyAndConsumeProof(ctx, in, admit)
}

func (s *sourceCapturingChallengeHandler) VerifyAndEnroll(ctx context.Context, in transport.VerifyEnrollInput, admit transport.ProofAdmissionGate) (*transport.EnrollAuthResult, error) {
	return s.inner.VerifyAndEnroll(ctx, in, admit)
}

func portOf(t *testing.T, addr string) string {
	t.Helper()
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

var _ = credentials.NewTLS
var _ = fmt.Sprint
var _ = errors.New
