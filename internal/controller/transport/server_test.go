package transport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func generateTestPKI(t *testing.T, dnsName string) (caPool *x509.CertPool, serverCert tls.Certificate, clientCert tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "zedhub-test-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPool = x509.NewCertPool()
	caPool.AddCert(caCert)

	makeLeaf := func(serial int64, cn string, eku x509.ExtKeyUsage, dns []string, ips []net.IP) tls.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:  []x509.ExtKeyUsage{eku},
			DNSNames:     dns,
			IPAddresses:  ips,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{
			Certificate: [][]byte{der},
			PrivateKey:  key,
			Leaf:        leaf,
		}
	}

	serverCert = makeLeaf(2, dnsName, x509.ExtKeyUsageServerAuth, []string{dnsName}, []net.IP{net.ParseIP("127.0.0.1")})
	clientCert = makeLeaf(3, "cloudflared-origin-client", x509.ExtKeyUsageClientAuth, []string{"cloudflared.internal"}, nil)
	return caPool, serverCert, clientCert
}

func TestParseCFConnectingIP(t *testing.T) {
	ip, ok := ParseCFConnectingIP("203.0.113.10")
	if !ok || ip != netip.MustParseAddr("203.0.113.10") {
		t.Fatalf("ParseCFConnectingIP valid v4 = (%v, %v)", ip, ok)
	}
	ip6, ok := ParseCFConnectingIP("2001:db8::1")
	if !ok || ip6 != netip.MustParseAddr("2001:db8::1") {
		t.Fatalf("ParseCFConnectingIP valid v6 = (%v, %v)", ip6, ok)
	}
	bad := []string{
		"",
		" 203.0.113.10",
		"203.0.113.10 ",
		"203.0.113.10, 198.51.100.1",
		"203.0.113.10:443",
		"[2001:db8::1]",
		"fe80::1%eth0",
		"not-an-ip",
	}
	for _, s := range bad {
		if _, ok := ParseCFConnectingIP(s); ok {
			t.Fatalf("accepted invalid CF-Connecting-IP %q", s)
		}
	}
}

func TestAdmissionControllerADR060Budgets(t *testing.T) {
	clk := newFakeClock()
	adm := NewAdmissionController(clk.Now)

	srcA := netip.MustParseAddr("198.51.100.1")
	srcB := netip.MustParseAddr("198.51.100.2")

	// TLS concurrency: hold 20 from srcA, 21st rejected; release 1, next admitted.
	var releases []func()
	for i := 0; i < MaxTLSHandshakesPerSource; i++ {
		if i == 10 {
			clk.Advance(2 * time.Second) // refill burst without changing concurrency
		}
		rel, err := adm.AcquireTLSHandshake(srcA, true)
		if err != nil {
			t.Fatalf("AcquireTLSHandshake #%d failed: %v", i, err)
		}
		releases = append(releases, rel)
	}
	if _, err := adm.AcquireTLSHandshake(srcA, true); err == nil {
		t.Fatal("21st concurrent handshake for srcA was admitted")
	}
	// Different source srcB still succeeds.
	relB, err := adm.AcquireTLSHandshake(srcB, true)
	if err != nil {
		t.Fatalf("srcB failed while srcA full: %v", err)
	}
	relB()
	releases[0]()
	rel2, err := adm.AcquireTLSHandshake(srcA, true)
	if err != nil {
		t.Fatalf("AcquireTLSHandshake after release failed: %v", err)
	}
	rel2()
	for _, r := range releases[1:] {
		r()
	}

	// Proof verification workers: 32 concurrent, 33rd rejected immediately without queue.
	clk.Advance(10 * time.Second)
	var proofRels []func()
	for i := 0; i < MaxProofVerifyWorkers; i++ {
		var id [controlproto.Ed25519PublicKeySize]byte
		id[0] = byte(i + 1)
		rel, err := adm.AcquireProofVerification(id)
		if err != nil {
			t.Fatalf("AcquireProofVerification #%d failed: %v", i, err)
		}
		proofRels = append(proofRels, rel)
	}
	var extraID [controlproto.Ed25519PublicKeySize]byte
	extraID[0] = 99
	if _, err := adm.AcquireProofVerification(extraID); err == nil {
		t.Fatal("33rd proof worker admitted")
	}
	for _, r := range proofRels {
		r()
	}
}

func TestSubscriberQueueBounds(t *testing.T) {
	q := newSubscriberQueue(controlproto.MaxSubscriberQueueEntries, controlproto.MaxSubscriberQueueBytes)
	smallEnv := &controlv1.NetmapEnvelope{
		ProtocolMajor:   1,
		ProtocolMinor:   0,
		NetworkId:       "11111111-1111-4111-8111-111111111111",
		RecipientNodeId: "22222222-2222-4222-8222-222222222222",
		HistoryEpoch:    1,
		Seq:             1,
		BaseSeq:         0,
		PolicyRevision:  1,
		Payload: &controlv1.NetmapEnvelope_Snapshot{
			Snapshot: &controlv1.NetmapSnapshot{
				Self: &controlv1.SelfNode{
					NodeId:         "22222222-2222-4222-8222-222222222222",
					NetworkId:      "11111111-1111-4111-8111-111111111111",
					LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
					NodePublicKey:  make([]byte, 32),
					Addresses:      []string{"100.64.0.1/32"},
				},
			},
		},
	}
	for i := 0; i < controlproto.MaxSubscriberQueueEntries; i++ {
		if err := q.Enqueue(smallEnv); err != nil {
			t.Fatalf("Enqueue #%d failed: %v", i, err)
		}
	}
	if err := q.Enqueue(smallEnv); !errors.Is(err, ErrQueueOverflow) {
		t.Fatalf("9th enqueue err = %v, want ErrQueueOverflow", err)
	}
}

func TestAB05_SubscriberQueueOverflowIsolatedFromHealthyStream(t *testing.T) {
	env := &controlv1.NetmapEnvelope{
		ProtocolMajor:   1,
		ProtocolMinor:   0,
		NetworkId:       "11111111-1111-4111-8111-111111111111",
		RecipientNodeId: "22222222-2222-4222-8222-222222222222",
		HistoryEpoch:    1,
		Seq:             1,
		BaseSeq:         0,
		PolicyRevision:  1,
		Payload: &controlv1.NetmapEnvelope_Snapshot{Snapshot: &controlv1.NetmapSnapshot{
			Self: &controlv1.SelfNode{
				NodeId: "22222222-2222-4222-8222-222222222222", NetworkId: "11111111-1111-4111-8111-111111111111",
				LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
				NodePublicKey:  make([]byte, 32), Addresses: []string{"100.64.0.1/32"},
			},
		}},
	}

	slowCtx, cancelSlow := context.WithCancel(context.Background())
	defer cancelSlow()
	slowQueue := newSubscriberQueue(1, controlproto.MaxSubscriberQueueBytes)
	healthyQueue := newSubscriberQueue(1, controlproto.MaxSubscriberQueueBytes)
	slow := &SubscriberSender{queue: slowQueue, cancel: cancelSlow}
	healthy := &SubscriberSender{queue: healthyQueue, cancel: func() {}}
	if err := slow.Send(env); err != nil {
		t.Fatal(err)
	}
	if err := slow.Send(env); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("slow sender overflow error = %v, want ResourceExhausted", err)
	}
	select {
	case <-slowCtx.Done():
	default:
		t.Fatal("overflow did not close slow stream")
	}
	if err := healthy.Send(env); err != nil {
		t.Fatalf("healthy sender blocked by slow queue: %v", err)
	}
	if _, ok := healthyQueue.Dequeue(t.Context()); !ok {
		t.Fatal("healthy queue lost its update")
	}
}

func TestServerFailClosedWithoutSeamsAndDispatchIsolation(t *testing.T) {
	caPool, serverCert, _ := generateTestPKI(t, "controller.test")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(ServerConfig{
		Certificates:      []tls.Certificate{serverCert},
		SourceAttribution: SourceAttributionDirectTCP,
		// ChallengeHandler and NetmapStreamer intentionally nil: must fail closed.
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx, ln) }()
	defer func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutCancel()
		_ = srv.Shutdown(shutCtx)
	}()

	// /healthz returns 200 OK with Cache-Control: no-store over TLS 1.3 HTTP/2.
	httpClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS13,
				MaxVersion: tls.VersionTLS13,
				RootCAs:    caPool,
				ServerName: "controller.test",
				NextProtos: []string{"h2"},
			},
			ForceAttemptHTTP2: true,
		},
		Timeout: 3 * time.Second,
	}
	resp, err := httpClient.Get("https://" + ln.Addr().String() + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/healthz status = %d, want 200", resp.StatusCode)
	}

	// /api/v1/networks stays denied without REST handler (P1-03/AB-15).
	apiResp, err := httpClient.Get("https://" + ln.Addr().String() + "/api/v1/networks")
	if err != nil {
		t.Fatal(err)
	}
	_ = apiResp.Body.Close()
	if apiResp.StatusCode != http.StatusForbidden {
		t.Fatalf("/api/v1/networks status = %d, want 403", apiResp.StatusCode)
	}

	// gRPC Connect hello succeeds, then challenge fails closed without P1-07 handler.
	cc, err := grpc.NewClient(
		"passthrough:///"+ln.Addr().String(),
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			MinVersion: tls.VersionTLS13,
			MaxVersion: tls.VersionTLS13,
			RootCAs:    caPool,
			ServerName: "controller.test",
			NextProtos: []string{"h2"},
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
	defer func() { _ = cc.Close() }()

	client := controlv1.NewControlServiceClient(cc)
	stream, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Hello{
			Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 0},
		},
	}); err != nil {
		t.Fatal(err)
	}
	helloResp, err := stream.Recv()
	if err != nil {
		t.Fatalf("hello Recv failed: %v", err)
	}
	if helloResp.GetHello().GetSelectedMajor() != 1 || helloResp.GetHello().GetSelectedMinor() != 0 {
		t.Fatalf("unexpected hello response: %+v", helloResp)
	}
	if err := stream.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_ChallengeRequest{
			ChallengeRequest: &controlv1.IssueMachineChallengeRequest{
				MachinePublicKey: make([]byte, 32),
				Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
				NetworkId:        "11111111-1111-4111-8111-111111111111",
				NodeId:           "22222222-2222-4222-8222-222222222222",
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	_, err = stream.Recv()
	// ADR-144: canceling the RPC parent to join a blocked Recv terminates
	// the HTTP transport before the handler's refusal trailer can be written.
	if status.Code(err) != codes.Canceled {
		t.Fatalf("challenge without handler err = %v, want Canceled", err)
	}
}

func FuzzParseCFConnectingIP(f *testing.F) {
	f.Add("203.0.113.10")
	f.Add("2001:db8::1")
	f.Add("")
	f.Add("1.2.3.4, 5.6.7.8")
	f.Fuzz(func(t *testing.T, raw string) {
		addr, ok := ParseCFConnectingIP(raw)
		if !ok {
			return
		}
		if !addr.IsValid() || addr.Zone() != "" {
			t.Fatalf("accepted invalid addr %v", addr)
		}
	})
}

type acceptSignalListener struct {
	net.Listener
	accepted chan struct{}
	once     sync.Once
}

func (l *acceptSignalListener) Accept() (net.Conn, error) {
	l.once.Do(func() { close(l.accepted) })
	return l.Listener.Accept()
}

// P1-06: cancel only after Serve owns the listener; scheduler speed must not
// decide whether this exercises an active server or an already-canceled startup.
func TestServerShutdownAfterServeContextCanceled(t *testing.T) {
	_, serverCert, _ := generateTestPKI(t, "controller.test")
	for range 50 {
		t.Run("cancel_after_accept", func(t *testing.T) {
			inner, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = inner.Close() }()
			ln := &acceptSignalListener{Listener: inner, accepted: make(chan struct{})}
			srv, err := NewServer(ServerConfig{Certificates: []tls.Certificate{serverCert}})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan struct{})
			var serveErr error
			go func() {
				serveErr = srv.Serve(ctx, ln)
				close(done)
			}()
			defer func() {
				cancel()
				_ = ln.Close()
				select {
				case <-done:
				case <-time.After(2 * time.Second):
					t.Error("Serve goroutine did not stop during cleanup")
				}
			}()
			select {
			case <-ln.accepted:
			case <-done:
				t.Fatalf("Serve ended before accepting: %v", serveErr)
			case <-time.After(2 * time.Second):
				t.Fatal("Serve did not start accepting")
			}
			cancel()
			shutCtx, shutCancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer shutCancel()
			if err := srv.Shutdown(shutCtx); err != nil {
				t.Fatalf("Shutdown after canceled Serve: %v", err)
			}
			select {
			case <-done:
				if serveErr != nil {
					t.Fatalf("Serve: %v", serveErr)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("Serve did not return after Shutdown")
			}
		})
	}
}

func TestServerShutdownRacingServe(t *testing.T) {
	_, serverCert, _ := generateTestPKI(t, "controller.test")
	for i := range 50 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv, err := NewServer(ServerConfig{Certificates: []tls.Certificate{serverCert}})
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		serve := func() { done <- srv.Serve(context.Background(), ln) }
		shutdown := func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if err := srv.Shutdown(ctx); err != nil {
				t.Errorf("iteration %d: Shutdown returned %v", i, err)
			}
		}
		if i%2 == 0 {
			go serve()
			shutdown()
		} else {
			shutdown()
			go serve()
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("iteration %d: Serve returned %v", i, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("iteration %d: Serve did not return after Shutdown", i)
		}
		_ = ln.Close()
	}
}
