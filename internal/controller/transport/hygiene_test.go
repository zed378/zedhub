package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type hygieneStream struct {
	grpc.ServerStream
	ctx  context.Context
	msgs []*controlv1.AgentMessage
	err  error
}

func (s *hygieneStream) Context() context.Context              { return s.ctx }
func (*hygieneStream) Send(*controlv1.ControllerMessage) error { return nil }
func (s *hygieneStream) Recv() (*controlv1.AgentMessage, error) {
	if len(s.msgs) == 0 {
		return nil, s.err
	}
	m := s.msgs[0]
	s.msgs = s.msgs[1:]
	return m, nil
}

type hygieneChallengeHandler struct {
	ChallengeHandler
	err error
}

func (h hygieneChallengeHandler) IssueChallenge(context.Context, IssueChallengeInput) (*controlv1.MachineChallenge, error) {
	return nil, h.err
}

// AB-21: both receive and authentication dependencies can carry peer input in errors.
func TestAB21_ConnectEarlyFailuresRedactDiagnostics(t *testing.T) {
	const canary = "SYNTHETIC_SECRET_transport_credential"
	unsafeStatus, err := status.New(codes.Unavailable, canary).WithDetails(&errdetails.DebugInfo{Detail: canary})
	if err != nil {
		t.Fatal("construct status details")
	}
	for _, stage := range []string{"hello receive", "challenge receive", "challenge handler"} {
		t.Run(stage, func(t *testing.T) {
			adm := NewAdmissionController(nil)
			svc := &controlService{admission: adm, registry: NewStreamRegistry(4, adm),
				challengeHandler:  hygieneChallengeHandler{err: unsafeStatus.Err()},
				handshakeDeadline: time.Second, writeDeadline: time.Second}
			stream := &hygieneStream{ctx: t.Context(), err: unsafeStatus.Err()}
			if stage != "hello receive" {
				stream.msgs = append(stream.msgs, &controlv1.AgentMessage{Payload: &controlv1.AgentMessage_Hello{
					Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1},
				}})
			}
			if stage == "challenge handler" {
				stream.msgs = append(stream.msgs, &controlv1.AgentMessage{Payload: &controlv1.AgentMessage_ChallengeRequest{
					ChallengeRequest: &controlv1.IssueMachineChallengeRequest{
						MachinePublicKey: make([]byte, controlproto.Ed25519PublicKeySize),
						Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
						NetworkId:        "11111111-1111-4111-8111-111111111111", NodeId: "22222222-2222-4222-8222-222222222222",
					},
				}})
			}
			err := svc.Connect(stream)
			if status.Code(err) != codes.Unavailable {
				t.Fatal("lost failure category")
			}
			if strings.Contains(err.Error(), canary) || len(status.Convert(err).Details()) != 0 {
				t.Fatal("Connect exposed dependency diagnostics")
			}
		})
	}
}

type hygieneLogCapture struct{ lines chan string }

func (w hygieneLogCapture) Write(p []byte) (int, error) {
	w.lines <- string(p)
	return len(p), nil
}

type hygieneListener struct {
	conn     net.Conn
	mu       sync.Mutex
	accepted bool
	done     chan struct{}
	once     sync.Once
}

func (l *hygieneListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if !l.accepted {
		l.accepted = true
		l.mu.Unlock()
		return l.conn, nil
	}
	l.mu.Unlock()
	<-l.done
	return nil, net.ErrClosed
}
func (l *hygieneListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *hygieneListener) Addr() net.Addr { return l.conn.LocalAddr() }

// AB-21: net/http's implicit TLS logger must not become a second, raw-error sink.
func TestAB21_HTTPHandshakeDiagnosticRedacted(t *testing.T) {
	const canary = "SYNTHETIC_SECRET_tls_callback"
	lines := make(chan string, 8)
	previous := log.Writer()
	log.SetOutput(hygieneLogCapture{lines: lines})
	defer log.SetOutput(previous)
	srv, err := NewServer(ServerConfig{ErrorLogWriter: hygieneLogCapture{lines: lines}, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return nil, errors.New(canary)
	}})
	if err != nil {
		t.Fatal("create server")
	}
	serverConn, clientConn := net.Pipe()
	defer func() { _ = serverConn.Close() }()
	defer func() { _ = clientConn.Close() }()
	ln := &hygieneListener{conn: serverConn, done: make(chan struct{})}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(t.Context(), ln) }()
	defer func() {
		_ = ln.Close()
		if err := <-done; err != nil {
			t.Error("server teardown failed")
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client := tls.Client(clientConn, &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "synthetic-route.invalid"})
	if err := client.HandshakeContext(ctx); err == nil {
		t.Fatal("TLS failure accepted")
	}
	select {
	case line := <-lines:
		if strings.Contains(line, canary) || strings.Contains(line, "synthetic-route.invalid") {
			t.Fatal("HTTP diagnostic exposed raw TLS input")
		}
	case <-ctx.Done():
		t.Fatal("missing safe transport diagnostic")
	}
}

// AB-21: disabled diagnostics must never escape to the global process logger.
func TestAB21_HTTPDiagnosticNilWriterIsSilent(t *testing.T) {
	var global bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&global)
	defer log.SetOutput(previous)
	srv, err := NewServer(ServerConfig{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return nil, errors.New("synthetic-certificate-failure")
	}})
	if err != nil {
		t.Fatal("create server")
	}
	srv.httpServer.ErrorLog.Print("synthetic-diagnostic-input")
	if global.Len() != 0 {
		t.Fatal("disabled HTTP diagnostic escaped to global logger")
	}
}

// AB-21: injected destinations receive only the fixed transport category.
func TestAB21_HTTPDiagnosticUsesConfiguredWriter(t *testing.T) {
	var configured, global bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&global)
	defer log.SetOutput(previous)
	srv, err := NewServer(ServerConfig{ErrorLogWriter: &configured, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return nil, errors.New("synthetic-certificate-failure")
	}})
	if err != nil {
		t.Fatal("create server")
	}
	srv.httpServer.ErrorLog.Print("synthetic-diagnostic-input")
	if global.Len() != 0 || strings.Count(configured.String(), "\n") != 1 ||
		!strings.Contains(configured.String(), "event=transport_error outcome=failure reason=failure") ||
		strings.Contains(configured.String(), "synthetic") {
		t.Fatal("HTTP diagnostic did not use the configured sanitized destination")
	}
}

var _ io.Writer = hygieneLogCapture{}
