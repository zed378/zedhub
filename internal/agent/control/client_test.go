package control

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/diag"
	"github.com/zed378/zedhub/internal/preauthkey"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestAB21_KeepaliveAcceptedOnlyAfterSubscriptionAndRateLimited(t *testing.T) {
	var s keepaliveState
	if err := s.accept(false, time.Unix(100, 0)); !errors.Is(err, errKeepaliveProtocolViolation) {
		t.Fatalf("keepalive before subscription = %v, want protocol violation", err)
	}
	for i := 0; i < 6; i++ {
		if err := s.accept(true, time.Unix(200+int64(i), 0)); err != nil {
			t.Fatalf("keepalive %d rejected: %v", i, err)
		}
	}
	if err := s.accept(true, time.Unix(206, 0)); !errors.Is(err, errKeepaliveRateCap) {
		t.Fatalf("seventh keepalive = %v, want rate cap", err)
	}
}

// ADR-139/AB-21: a rolling window releases only expired slots, including
// the exact 60-second boundary; rejected messages must not consume a slot.
func TestAB21_KeepaliveRollingWindowRecoversOneSlotAtATime(t *testing.T) {
	var s keepaliveState
	start := time.Unix(200, 0)
	for i := range 6 {
		if err := s.accept(true, start.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatalf("initial keepalive %d: %v", i, err)
		}
	}
	for _, tc := range []struct {
		offset time.Duration
		want   error
	}{
		{60*time.Second - time.Nanosecond, errKeepaliveRateCap},
		{60 * time.Second, nil},
		{60 * time.Second, errKeepaliveRateCap},
		{61 * time.Second, nil},
		{61 * time.Second, errKeepaliveRateCap},
		{121 * time.Second, nil},
	} {
		if err := s.accept(true, start.Add(tc.offset)); !errors.Is(err, tc.want) {
			t.Fatalf("keepalive at %v = %v, want %v", tc.offset, err, tc.want)
		}
	}
}

func TestParseControllerURL(t *testing.T) {
	ep, err := ParseControllerURL("https://Ctrl.Example.TEST")
	if err != nil {
		t.Fatalf("ParseControllerURL valid failed: %v", err)
	}
	if ep.Host != "ctrl.example.test" || ep.Port != 443 || ep.Origin != "https://ctrl.example.test:443" {
		t.Fatalf("unexpected endpoint: %+v", ep)
	}

	ep6, err := ParseControllerURL("https://[2001:DB8::1]:8443/")
	if err != nil {
		t.Fatalf("ParseControllerURL IPv6 failed: %v", err)
	}
	if ep6.Host != "2001:db8::1" || ep6.Port != 8443 || ep6.Origin != "https://[2001:db8::1]:8443" {
		t.Fatalf("unexpected IPv6 endpoint: %+v", ep6)
	}

	bad := []string{
		"",
		"http://ctrl.example.test",
		"https://user:pass@ctrl.example.test",
		"https://ctrl.example.test/api/v1",
		"https://ctrl.example.test?foo=bar",
		"https://ctrl.example.test#frag",
		"https://ctrl.example.test:0",
		"https://ctrl.example.test:99999",
		" https://ctrl.example.test",
		"https://[fe80::1%25eth0]:443",
		"https://[127.0.0.1]:443",
		"https://[127.0.0.1]",
		"https://ctrl.example.test/%2f",
		"https://user:SYNTHETIC_SECRET_url@ctrl.example.test",
	}
	for _, raw := range bad {
		if _, err := ParseControllerURL(raw); err == nil {
			t.Fatalf("accepted invalid controller URL %q", raw)
		} else if strings.Contains(err.Error(), "SYNTHETIC_SECRET_") {
			t.Fatalf("ParseControllerURL error leaked input: %v", err)
		}
	}
}

func TestProxyCredentialsRedaction(t *testing.T) {
	secret := "SYNTHETIC_SECRET_proxy_pass_123"
	creds, err := NewBasicProxyCredentials("agent-proxy", secret)
	if err != nil {
		t.Fatalf("NewBasicProxyCredentials failed: %v", err)
	}
	cfg, err := ParseProxyConfig([]byte(`{"url":"http://127.0.0.1:8080","credentialsFile":"/etc/zedhub/proxy.creds"}`), creds)
	if err != nil {
		t.Fatalf("ParseProxyConfig failed: %v", err)
	}

	// Ensure even unexported structs containing creds never print the secret (AB-21).
	type holder struct {
		c *ProxyConfig
	}
	h := holder{c: cfg}

	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	logger.Info("proxy", "creds", creds, "cfg", cfg)

	outputs := []string{
		fmt.Sprint(creds),
		fmt.Sprintf("%+v", creds),
		fmt.Sprintf("%#v", creds),
		fmt.Sprintf("%+v", h),
		buf.String(),
	}
	for _, out := range outputs {
		if strings.Contains(out, secret) || strings.Contains(out, "agent-proxy") {
			t.Fatalf("secret leaked in formatted output: %s", out)
		}
		if err := diag.ScanForSecretPatterns(context.Background(), strings.NewReader(out)); err != nil {
			t.Fatalf("secret scanner failed on proxy output: %v", err)
		}
	}
}

func TestParseProxyConfigADR081(t *testing.T) {
	creds, err := NewBasicProxyCredentials("u", "p")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseProxyConfig([]byte(`{"url":"http://proxy.internal:3128"}`), nil); err != nil {
		t.Fatalf("valid none proxy config rejected: %v", err)
	}
	if _, err := ParseProxyConfig([]byte(`{"url":"http://proxy.internal:3128","credentialsFile":"/etc/zedhub/proxy.creds"}`), creds); err != nil {
		t.Fatalf("valid basic proxy config rejected: %v", err)
	}

	bad := []struct {
		cfg   string
		creds *ProxyCredentials
	}{
		{`{"url":"socks5://proxy.internal:1080"}`, nil},
		{`{"url":"http://user:pass@proxy.internal:3128"}`, nil},
		{`{"url":"http://proxy.internal:3128","auth_scheme":"digest"}`, creds},
		{`{"url":"http://proxy.internal:3128/path"}`, nil},
		{`{"url":"http://proxy.internal:3128","credentialsFile":"/etc/zedhub/proxy.creds"}`, nil},
		{`{"url":"http://proxy.internal:3128"}`, creds},
		{`{"unknown_key":"1"}`, nil},
	}
	for _, tc := range bad {
		if _, err := ParseProxyConfig([]byte(tc.cfg), tc.creds); err == nil {
			t.Fatalf("accepted invalid proxy config %q", tc.cfg)
		}
	}
}

func TestParseHTTPConnectResponse(t *testing.T) {
	if err := ParseHTTPConnectResponse(strings.NewReader("HTTP/1.1 200 Connection Established\r\nProxy-Agent: test\r\n\r\n")); err != nil {
		t.Fatalf("valid 200 CONNECT rejected: %v", err)
	}
	bad := []string{
		"",
		"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n",
		"HTTP/1.1 403 Forbidden\r\n\r\n",
		"HTTP/1.1 502 Bad Gateway\r\n\r\n",
		"GARBAGE\r\n\r\n",
		"HTTP/1.1 200 OK\r\n" + strings.Repeat("X-Pad: a\r\n", 2000) + "\r\n",
	}
	for _, raw := range bad {
		if err := ParseHTTPConnectResponse(strings.NewReader(raw)); err == nil {
			t.Fatalf("accepted invalid CONNECT response %q", raw[:min(len(raw), 40)])
		}
	}
}

func TestNextBackoffADR046(t *testing.T) {
	for attempt := 0; attempt < 20; attempt++ {
		capDur := controlproto.ReconnectBackoffInitial << min(attempt, 6)
		if capDur > controlproto.ReconnectBackoffMax {
			capDur = controlproto.ReconnectBackoffMax
		}
		d := NextBackoff(attempt)
		if d < 0 || d > capDur {
			t.Fatalf("NextBackoff(%d) = %v outside [0, %v]", attempt, d, capDur)
		}
	}
}

func TestClientFailClosedWithoutSeams(t *testing.T) {
	_, err := NewClient(ClientConfig{
		ControllerURL: "https://controller.test:443",
	})
	if err == nil {
		t.Fatal("NewClient succeeded without Authenticator and NetmapHandler")
	}

	_, err = NewClient(ClientConfig{
		ControllerURL: "http://controller.test:443",
		Authenticator: noopAuthenticator{},
		NetmapHandler: noopNetmapHandler{},
	})
	if err == nil {
		t.Fatal("NewClient accepted plaintext http:// URL")
	}
}

func TestClientFormattingRedactsSecrets(t *testing.T) {
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	pak, err := preauthkey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	const proxyPass = "SYNTHETIC_SECRET_client_proxy_pass"
	creds, err := NewBasicProxyCredentials("client-proxy-user", proxyPass)
	if err != nil {
		t.Fatal(err)
	}
	proxyCfg, err := ParseProxyConfig([]byte(`{"url":"http://127.0.0.1:8080","credentialsFile":"/etc/zedhub/proxy.creds"}`), creds)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := NewEnrollAuthenticator(EnrollAuthenticatorConfig{
		Identity:     id,
		PreAuthKey:   pak,
		ControllerID: "ctrl.test",
		NetworkID:    "11111111-1111-4111-8111-111111111111",
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := ClientConfig{
		ControllerURL: "https://controller.test:443",
		Proxy:         proxyCfg,
		Authenticator: auth,
		NetmapHandler: noopNetmapHandler{},
	}
	cli, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	logger.Info("client", "client", cli, "config", cfg)

	outputs := []string{
		fmt.Sprint(cli),
		fmt.Sprintf("%+v", cli),
		fmt.Sprintf("%#v", cli),
		fmt.Sprint(cfg),
		fmt.Sprintf("%+v", cfg),
		fmt.Sprintf("%#v", cfg),
		logBuf.String(),
	}
	for _, out := range outputs {
		for _, forbidden := range []string{proxyPass, "client-proxy-user", pak.WireValue(), "zhpa_"} {
			if strings.Contains(out, forbidden) {
				t.Fatalf("client formatting leaked secret material: %s", out)
			}
		}
		if err := diag.ScanForSecretPatterns(context.Background(), strings.NewReader(out)); err != nil {
			t.Fatalf("secret scanner flagged client output: %v", err)
		}
	}
}

type fakeHostileControlServer struct {
	controlv1.UnimplementedControlServiceServer
	mu             sync.Mutex
	seenHeaderKeys []string
	sendHeaders    metadata.MD
	returnErr      error
}

func (s *fakeHostileControlServer) Connect(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
	if md, ok := metadata.FromIncomingContext(stream.Context()); ok {
		s.mu.Lock()
		for k := range md {
			s.seenHeaderKeys = append(s.seenHeaderKeys, k)
		}
		s.mu.Unlock()
	}
	if len(s.sendHeaders) > 0 {
		_ = stream.SetHeader(s.sendHeaders)
	}
	_, _ = stream.Recv()
	return s.returnErr
}

func TestClient_RejectsConcurrentRunAndDial(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	cli, err := NewClient(ClientConfig{
		ControllerURL: "https://127.0.0.1:1",
		DialTimeout:   50 * time.Millisecond,
		Authenticator: noopAuthenticator{},
		NetmapHandler: noopNetmapHandler{},
		WaitBackoff: func(ctx context.Context, _ time.Duration) error {
			select {
			case <-started:
			default:
				close(started)
			}
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- cli.Run(ctx)
	}()
	<-started

	if err := cli.Run(context.Background()); !errors.Is(err, ErrClientAlreadyRunning) {
		t.Fatalf("concurrent Run err = %v, want ErrClientAlreadyRunning", err)
	}
	if err := cli.DialAndRunOnce(context.Background()); !errors.Is(err, ErrClientAlreadyRunning) {
		t.Fatalf("concurrent DialAndRunOnce err = %v, want ErrClientAlreadyRunning", err)
	}

	close(release)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run exit err = %v, want context.Canceled", err)
	}
}

func TestClient_StripsMetadataAndSanitizesServerResponses(t *testing.T) {
	cert, pool := testSelfSignedServerCert(t, "127.0.0.1")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	fakeSrv := &fakeHostileControlServer{
		sendHeaders: metadata.Pairs(
			"location", "https://evil.example/redirect",
			"alt-svc", `h2="evil.example:443"`,
			"set-cookie", "session=SYNTHETIC_SECRET_cookie",
		),
		returnErr: status.Error(codes.PermissionDenied, "SYNTHETIC_SECRET_remote_msg zhpa_leak123\r\nforged=line"),
	}
	gs := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(&tls.Config{
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h2"},
		})),
		grpc.ForceServerCodecV2(controlproto.BoundedCodec{}),
	)
	controlv1.RegisterControlServiceServer(gs, fakeSrv)
	go func() { _ = gs.Serve(ln) }()
	defer gs.Stop()

	cli, err := NewClient(ClientConfig{
		ControllerURL: "https://" + ln.Addr().String(),
		RootCAs:       pool,
		DialTimeout:   2 * time.Second,
		Authenticator: noopAuthenticator{},
		NetmapHandler: noopNetmapHandler{},
	})
	if err != nil {
		t.Fatal(err)
	}
	origAuthority := cli.Endpoint().Authority()

	// Caller context carries untrusted headers and credentials; Client must strip them.
	callerCtx, cancel := context.WithTimeout(metadata.NewOutgoingContext(context.Background(), metadata.Pairs(
		"cf-connecting-ip", "203.0.113.99",
		"x-forwarded-for", "198.51.100.1",
		"x-real-ip", "192.0.2.5",
		"authorization", "Bearer "+"SYNTHETIC_SECRET_caller",
	)), 3*time.Second)
	defer cancel()

	runErr := cli.DialAndRunOnce(callerCtx)
	if runErr == nil {
		t.Fatal("expected PermissionDenied error from hostile server")
	}
	if status.Code(runErr) != codes.PermissionDenied {
		t.Fatalf("status code = %v, want PermissionDenied", status.Code(runErr))
	}
	for _, forbidden := range []string{"SYNTHETIC_SECRET_", "zhpa_", "\r", "\n", "forged=line"} {
		if strings.Contains(runErr.Error(), forbidden) {
			t.Fatalf("sanitized error leaked %q: %v", forbidden, runErr)
		}
	}
	if err := diag.ScanForSecretPatterns(context.Background(), strings.NewReader(runErr.Error())); err != nil {
		t.Fatalf("secret scanner flagged error: %v", err)
	}
	if cli.Endpoint().Authority() != origAuthority {
		t.Fatalf("client endpoint mutated by server headers: got %s want %s", cli.Endpoint().Authority(), origAuthority)
	}

	fakeSrv.mu.Lock()
	defer fakeSrv.mu.Unlock()
	for _, k := range fakeSrv.seenHeaderKeys {
		switch k {
		case "cf-connecting-ip", "x-forwarded-for", "x-real-ip", "authorization":
			t.Fatalf("client transmitted caller outgoing metadata header %q", k)
		}
	}
}

type noopAuthenticator struct{}

func (noopAuthenticator) PrepareChallenge(context.Context, controlproto.ProtocolVersion) (*controlv1.IssueMachineChallengeRequest, error) {
	return nil, errors.New("not implemented")
}

func (noopAuthenticator) SignChallenge(context.Context, controlproto.ProtocolVersion, *controlv1.MachineChallenge) (*controlv1.AgentMessage, error) {
	return nil, errors.New("not implemented")
}

func (noopAuthenticator) OnAuthenticated(context.Context, *controlv1.ControllerMessage) error {
	return errors.New("not implemented")
}

type noopNetmapHandler struct{}

func (noopNetmapHandler) BuildSubscribeRequest(context.Context, controlproto.ProtocolVersion) (*controlv1.SubscribeNetmapRequest, error) {
	return nil, errors.New("not implemented")
}

func (noopNetmapHandler) HandleNetmap(context.Context, *controlv1.NetmapEnvelope) error {
	return errors.New("not implemented")
}

func FuzzParseControllerURL(f *testing.F) {
	f.Add("https://controller.example:443")
	f.Add("http://controller.example")
	f.Add("")
	f.Fuzz(func(t *testing.T, raw string) {
		ep, err := ParseControllerURL(raw)
		if err != nil {
			return
		}
		if !strings.HasPrefix(ep.Origin, "https://") || ep.Port == 0 {
			t.Fatalf("invalid normalized origin: %+v", ep)
		}
	})
}

func FuzzParseProxyConfig(f *testing.F) {
	f.Add([]byte(`{"url":"http://127.0.0.1:8080"}`))
	f.Add([]byte(`{"url":"socks5://127.0.0.1:1080"}`))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseProxyConfig(data, nil)
	})
}

func FuzzParseHTTPConnectResponse(f *testing.F) {
	f.Add("HTTP/1.1 200 Connection Established\r\n\r\n")
	f.Add("HTTP/1.1 407 Proxy Auth Required\r\n\r\n")
	f.Add("")
	f.Fuzz(func(t *testing.T, raw string) {
		_ = ParseHTTPConnectResponse(strings.NewReader(raw))
	})
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

var _ = time.Second

type compatMockServer struct {
	controlv1.UnimplementedControlServiceServer
	handler func(grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error
}

func (s *compatMockServer) Connect(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
	return s.handler(stream)
}

type stubAuthOK struct{}

func (stubAuthOK) PrepareChallenge(_ context.Context, _ controlproto.ProtocolVersion) (*controlv1.IssueMachineChallengeRequest, error) {
	return &controlv1.IssueMachineChallengeRequest{
		MachinePublicKey: bytes.Repeat([]byte{1}, controlproto.Ed25519PublicKeySize),
		Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
		NetworkId:        "11111111-1111-4111-8111-111111111111",
		NodeId:           "22222222-2222-4222-8222-222222222222",
	}, nil
}

func (stubAuthOK) SignChallenge(_ context.Context, v controlproto.ProtocolVersion, ch *controlv1.MachineChallenge) (*controlv1.AgentMessage, error) {
	return &controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Proof{
			Proof: &controlv1.ProveMachineChallengeRequest{
				AttemptId:        append([]byte(nil), ch.GetAttemptId()...),
				MachinePublicKey: bytes.Repeat([]byte{1}, controlproto.Ed25519PublicKeySize),
				Signature:        bytes.Repeat([]byte{2}, controlproto.Ed25519SignatureSize),
				Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
				NetworkId:        "11111111-1111-4111-8111-111111111111",
				NodeId:           "22222222-2222-4222-8222-222222222222",
				SelectedMajor:    v.Major,
				SelectedMinor:    v.Minor,
			},
		},
	}, nil
}

func (stubAuthOK) OnAuthenticated(context.Context, *controlv1.ControllerMessage) error {
	return nil
}

type nilSubscribeNetmapHandler struct{}

func (nilSubscribeNetmapHandler) BuildSubscribeRequest(context.Context, controlproto.ProtocolVersion) (*controlv1.SubscribeNetmapRequest, error) {
	return nil, nil
}

func (nilSubscribeNetmapHandler) HandleNetmap(context.Context, *controlv1.NetmapEnvelope) error {
	return nil
}

func TestClient_CompatibilityAndFraming(t *testing.T) {
	t.Run("missing-hello-payload-not-classified-version-refused", func(t *testing.T) {
		cert, pool := testSelfSignedServerCert(t, "127.0.0.1")
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()

		gs := grpc.NewServer(
			grpc.Creds(credentials.NewTLS(&tls.Config{
				MinVersion:   tls.VersionTLS13,
				MaxVersion:   tls.VersionTLS13,
				Certificates: []tls.Certificate{cert},
				NextProtos:   []string{"h2"},
			})),
			grpc.ForceServerCodecV2(controlproto.BoundedCodec{}),
		)
		controlv1.RegisterControlServiceServer(gs, &compatMockServer{
			handler: func(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
				if _, err := stream.Recv(); err != nil {
					return err
				}
				return stream.Send(&controlv1.ControllerMessage{
					Payload: &controlv1.ControllerMessage_Keepalive{Keepalive: &controlv1.Keepalive{}},
				})
			},
		})
		go func() { _ = gs.Serve(ln) }()
		defer gs.Stop()

		cli, err := NewClient(ClientConfig{
			ControllerURL: "https://" + ln.Addr().String(),
			RootCAs:       pool,
			DialTimeout:   2 * time.Second,
			Authenticator: noopAuthenticator{},
			NetmapHandler: noopNetmapHandler{},
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		runErr := cli.DialAndRunOnce(ctx)
		if runErr == nil {
			t.Fatal("expected error when server sends Keepalive instead of Hello")
		}
		if errors.Is(runErr, controlproto.ErrUnsupportedVersion) {
			t.Fatalf("non-hello frame misclassified as ErrUnsupportedVersion: %v", runErr)
		}
		if got := AttemptCategory(runErr); got == "version_refused" {
			t.Fatalf("AttemptCategory = %q, must not be version_refused for unexpected Keepalive", got)
		}
	})

	t.Run("nil-subscribe-request-fails-closed-without-panic", func(t *testing.T) {
		cert, pool := testSelfSignedServerCert(t, "127.0.0.1")
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()

		gs := grpc.NewServer(
			grpc.Creds(credentials.NewTLS(&tls.Config{
				MinVersion:   tls.VersionTLS13,
				MaxVersion:   tls.VersionTLS13,
				Certificates: []tls.Certificate{cert},
				NextProtos:   []string{"h2"},
			})),
			grpc.ForceServerCodecV2(controlproto.BoundedCodec{}),
		)
		controlv1.RegisterControlServiceServer(gs, &compatMockServer{
			handler: func(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
				if _, err := stream.Recv(); err != nil {
					return err
				}
				if err := stream.Send(&controlv1.ControllerMessage{
					Payload: &controlv1.ControllerMessage_Hello{Hello: &controlv1.VersionHelloResponse{
						SelectedMajor: 1,
						SelectedMinor: 0,
					}},
				}); err != nil {
					return err
				}
				if _, err := stream.Recv(); err != nil {
					return err
				}
				if err := stream.Send(&controlv1.ControllerMessage{
					Payload: &controlv1.ControllerMessage_Challenge{Challenge: &controlv1.MachineChallenge{
						Nonce:               bytes.Repeat([]byte{2}, controlproto.NonceSize),
						AttemptId:           bytes.Repeat([]byte{1}, controlproto.AttemptIDSize),
						ControllerBootEpoch: bytes.Repeat([]byte{3}, controlproto.BootEpochSize),
						ControllerId:        "ctrl.test",
						SelectedMajor:       1,
						SelectedMinor:       0,
					}},
				}); err != nil {
					return err
				}
				if _, err := stream.Recv(); err != nil {
					return err
				}
				return stream.Send(&controlv1.ControllerMessage{
					Payload: &controlv1.ControllerMessage_ProofResult{ProofResult: &controlv1.MachineChallengeProofResponse{}},
				})
			},
		})
		go func() { _ = gs.Serve(ln) }()
		defer gs.Stop()

		cli, err := NewClient(ClientConfig{
			ControllerURL: "https://" + ln.Addr().String(),
			RootCAs:       pool,
			DialTimeout:   2 * time.Second,
			Authenticator: stubAuthOK{},
			NetmapHandler: nilSubscribeNetmapHandler{},
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := cli.DialAndRunOnce(ctx); err == nil {
			t.Fatal("expected error when BuildSubscribeRequest returns nil")
		}
	})

	t.Run("offer-hello-cloned-at-construction", func(t *testing.T) {
		cert, pool := testSelfSignedServerCert(t, "127.0.0.1")
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()

		seenHello := make(chan *controlv1.VersionHelloRequest, 1)
		gs := grpc.NewServer(
			grpc.Creds(credentials.NewTLS(&tls.Config{
				MinVersion:   tls.VersionTLS13,
				MaxVersion:   tls.VersionTLS13,
				Certificates: []tls.Certificate{cert},
				NextProtos:   []string{"h2"},
			})),
			grpc.ForceServerCodecV2(controlproto.BoundedCodec{}),
		)
		controlv1.RegisterControlServiceServer(gs, &compatMockServer{
			handler: func(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
				msg, err := stream.Recv()
				if err != nil {
					return err
				}
				seenHello <- msg.GetHello()
				return status.Error(codes.Aborted, "stop after hello")
			},
		})
		go func() { _ = gs.Serve(ln) }()
		defer gs.Stop()

		offer := &controlv1.VersionHelloRequest{
			MinimumMajor: 1,
			MaximumMajor: 1,
			MinimumMinor: 0,
			MaximumMinor: 0,
		}
		cli, err := NewClient(ClientConfig{
			ControllerURL: "https://" + ln.Addr().String(),
			RootCAs:       pool,
			DialTimeout:   2 * time.Second,
			OfferHello:    offer,
			Authenticator: noopAuthenticator{},
			NetmapHandler: noopNetmapHandler{},
		})
		if err != nil {
			t.Fatal(err)
		}
		// Mutate caller's OfferHello after construction; wire Hello must not change.
		offer.MinimumMajor = 99
		offer.MaximumMajor = 99

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		runErr := cli.DialAndRunOnce(ctx)

		select {
		case got := <-seenHello:
			if got == nil || got.GetMinimumMajor() != 1 || got.GetMaximumMajor() != 1 {
				t.Fatalf("wire Hello mutated via caller OfferHello pointer: %+v", got)
			}
		case <-ctx.Done():
			t.Fatalf("server did not receive Hello: %v (DialAndRunOnce returned %v)", ctx.Err(), runErr)
		}
	})
}

func TestClient_DialControlPreservesTypedTLSError(t *testing.T) {
	// AB-10 / AB-21: dialGRPCClient must preserve typed TLS verification errors
	// inside sanitizedLocalError so AttemptCategory reports tls_error instead
	// of dial_failed while Error() remains redacted.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "wrong.example.test"},
		DNSNames:     []string{"wrong.example.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: parsed}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		raw, aErr := ln.Accept()
		if aErr != nil {
			return
		}
		defer func() { _ = raw.Close() }()
		_ = raw.SetDeadline(time.Now().Add(2 * time.Second))
		tc := tls.Server(raw, &tls.Config{
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h2"},
		})
		_ = tc.Handshake()
	}()

	cli, err := NewClient(ClientConfig{
		ControllerURL: "https://" + ln.Addr().String(),
		RootCAs:       pool,
		DialTimeout:   time.Second,
		Authenticator: noopAuthenticator{},
		NetmapHandler: noopNetmapHandler{},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	runErr := cli.DialAndRunOnce(ctx)
	_ = ln.Close()
	<-done

	if runErr == nil {
		t.Fatal("expected wrong-host certificate rejection, got nil")
	}
	if got := AttemptCategory(runErr); got != "tls_error" {
		t.Fatalf("AttemptCategory = %q, want tls_error (err=%v)", got, runErr)
	}
	var hostnameErr x509.HostnameError
	if !errors.As(runErr, &hostnameErr) {
		t.Fatalf("expected x509.HostnameError in wrapped error, got %T (%v)", runErr, runErr)
	}
	if strings.Contains(runErr.Error(), "wrong.example.test") || strings.Contains(runErr.Error(), "127.0.0.1") {
		t.Fatalf("sanitized error leaked host details: %q", runErr.Error())
	}
}
