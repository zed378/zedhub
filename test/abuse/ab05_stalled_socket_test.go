package abuse

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// pipeListener hands out unbuffered connections, so no socket buffer hides a
// peer that stops reading.
type pipeListener struct {
	conns chan net.Conn
	once  sync.Once
	done  chan struct{}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (*pipeListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }

// closeSignalConn reports when the server closes its end.
type closeSignalConn struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func (c *closeSignalConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// stoppableConn stops reading after stop is closed, like a frozen process.
type stoppableConn struct {
	net.Conn
	stop    chan struct{}
	release chan struct{}
}

func (c *stoppableConn) Read(p []byte) (int, error) {
	select {
	case <-c.stop:
		<-c.release
		return 0, net.ErrClosed
	default:
		return c.Conn.Read(p)
	}
}

// tlsCloseNotifyWait is how long crypto/tls tries to send close_notify before
// it closes the socket. The controller cannot shorten it.
const tlsCloseNotifyWait = 5 * time.Second

// AB-05: when the peer stops reading the socket, a stream reset cannot be sent
// either, so the controller must close the connection. The bound is the write
// deadline plus the close_notify wait, which is longer than the ADR-148 join.
func TestAB05_ControlTransport_StalledSocketIsClosed(t *testing.T) {
	const writeDeadline = 300 * time.Millisecond
	pki := newSyntheticPKI(t, "controller.test")
	stop, release := make(chan struct{}), make(chan struct{})
	srv, err := transport.NewServer(transport.ServerConfig{
		Certificates:     []tls.Certificate{pki.serverCert},
		Admission:        transport.NewAdmissionController(nil),
		ChallengeHandler: newMockChallengeHandler(abCtrlNodeUUID),
		WriteDeadline:    writeDeadline,
		NetmapStreamer: &mockNetmapStreamer{
			onSubscribe: func(ctx context.Context, session *transport.AuthenticatedSession, sender *transport.SubscriberSender) error {
				close(stop)
				for seq := uint64(1); seq <= 6; seq++ {
					if err := sender.Send(makeMaxSizeValidSnapshot(session.NetworkID, session.NodeID, seq)); err != nil {
						return err
					}
				}
				<-ctx.Done()
				return nil
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln := &pipeListener{conns: make(chan net.Conn, 1), done: make(chan struct{})}
	serveCtx, cancelServe := context.WithCancel(context.Background())
	served := make(chan struct{})
	go func() { defer close(served); _ = srv.Serve(serveCtx, ln) }()
	t.Cleanup(func() {
		cancelServe()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		<-served
	})

	clientEnd, serverEnd := net.Pipe()
	serverConn := &closeSignalConn{Conn: serverEnd, closed: make(chan struct{})}
	ln.conns <- serverConn
	dialed := false
	cc, err := grpc.NewClient("passthrough:///controller.test",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) {
			if dialed {
				return nil, net.ErrClosed
			}
			dialed = true
			return &stoppableConn{Conn: clientEnd, stop: stop, release: release}, nil
		}),
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			MinVersion: tls.VersionTLS13, RootCAs: pki.caPool, ServerName: "controller.test", NextProtos: []string{"h2"},
		})),
		grpc.WithDefaultCallOptions(grpc.ForceCodecV2(controlproto.BoundedCodec{})))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { close(release); _ = cc.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream, err := controlv1.NewControlServiceClient(cc).Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	authenticateRawStream(t, stream, newMockAgentAuth(t, abCtrlNetUUID, abCtrlNodeUUID))
	if err := stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_NetmapRequest{
		NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1},
	}}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-serverConn.closed:
	case <-time.After(writeDeadline + tlsCloseNotifyWait + 2*time.Second):
		t.Fatal("controller kept a connection whose peer stopped reading")
	}
}
