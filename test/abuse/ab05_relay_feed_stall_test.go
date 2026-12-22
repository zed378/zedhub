package abuse_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/relayfeed"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/relay/feed"
	"github.com/zed378/zedhub/internal/relayproto"
	"github.com/zed378/zedhub/internal/relaytoken"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	relayv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/relay/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const (
	stallControllerID = "controller.ab05.test"
	stallServerName   = "controller.test"
	stallNetworkUUID  = "11111111-1111-4111-8111-111111111111"
	stallNodeUUID     = "22222222-2222-4222-8222-222222222222"
	stallH2Preface    = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
	stallH2Window     = 512 // Small enough to block a ~360 KiB RelayState while admitting the ~60 B challenge.

	// HTTP/2 frame types (RFC 9113).
	h2FrameData         = 0x0
	h2FrameHeaders      = 0x1
	h2FrameRstStream    = 0x3
	h2FrameSettings     = 0x4
	h2FramePing         = 0x6
	h2FrameGoAway       = 0x7
	h2FrameWindowUpdate = 0x8

	h2FlagEndStream  = 0x1
	h2FlagAck        = 0x1
	h2FlagEndHeaders = 0x4
)

type stallRelayIdentity struct {
	id   store.ID
	priv ed25519.PrivateKey
	pub  [relayproto.PublicKeySize]byte
}

func newStallRelayIdentity(t *testing.T, idx byte) stallRelayIdentity {
	t.Helper()
	// Synthetic deterministic seed; no real key material.
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(0x40) + idx + byte(i)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	var pub [relayproto.PublicKeySize]byte
	copy(pub[:], priv[ed25519.SeedSize:])
	id, err := store.ParseID(fmt.Sprintf("55555555-5555-4555-8555-%012x", int(idx)+1))
	if err != nil {
		t.Fatalf("ParseID: %v", err)
	}
	return stallRelayIdentity{id: id, priv: priv, pub: pub}
}

type stallSigner struct{ priv ed25519.PrivateKey }

func (s stallSigner) Sign(p relayproto.ChallengeTranscriptParams) ([relayproto.SignatureSize]byte, error) {
	return relayproto.SignChallenge(s.priv, p)
}

type stallFeedStore struct {
	mu           sync.RWMutex
	relays       map[store.ID]*store.Relay
	state        store.RelayFeedState
	stateReads   atomic.Int64
	stateReadHit chan struct{}
}

func newStallFeedStore(t *testing.T, relays []stallRelayIdentity) *stallFeedStore {
	t.Helper()
	now := time.Now().UTC().Unix()
	netID, err := store.ParseID(stallNetworkUUID)
	if err != nil {
		t.Fatal(err)
	}
	// Deterministic synthetic signing key seed for the advertised verification key.
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = 0x20 + byte(i)
	}
	signingPriv := ed25519.NewKeyFromSeed(seed)
	var signingPub [relayproto.PublicKeySize]byte
	copy(signingPub[:], signingPriv[ed25519.SeedSize:])
	signingKID := relaytoken.KeyID(signingPub)

	// MaxBlockEntries (4096) produces a valid ~360 KiB RelayState under the 512 KiB wire cap.
	revocations := make([]store.RelayRevocation, relayproto.MaxBlockEntries)
	for i := range revocations {
		nodeID, err := store.ParseID(fmt.Sprintf("00000000-0000-4000-8000-%012x", i+1))
		if err != nil {
			t.Fatal(err)
		}
		revocations[i] = store.RelayRevocation{
			NetworkID:          netID,
			NodeID:             nodeID,
			RevokedBeforeUnixS: now - 10,
			Reason:             store.RelayRevocationNodeDisabled,
		}
	}

	st := store.RelayFeedState{
		Revision: 1,
		SigningKeys: []store.RelaySigningKey{{
			KeyID:      signingKID,
			PublicKey:  signingPub,
			CreatedAt:  now - 60,
			ActivateAt: now - 60,
		}},
		Revocations:        revocations,
		ControllerTimeUnix: now,
	}
	// Verify the synthetic state passes production validation before serving.
	wire, err := relayfeed.WireState(st)
	if err != nil {
		t.Fatalf("WireState rejected test fixture: %v", err)
	}
	if size := proto.Size(wire); size < 256<<10 || size > relayproto.MaxStateMessageBytes {
		t.Fatalf("unexpected fixture RelayState size: %d bytes", size)
	}

	m := make(map[store.ID]*store.Relay, len(relays))
	for i, r := range relays {
		m[r.id] = &store.Relay{
			RelayID:        r.id,
			Name:           fmt.Sprintf("relay-%d", i),
			Hostname:       fmt.Sprintf("relay-%d.zhlab.test", i),
			TLSServerName:  fmt.Sprintf("relay-%d.zhlab.test", i),
			TCPPort:        store.DefaultRelayTCPPort,
			UDPSTUNPort:    store.DefaultRelayUDPSTUNPort,
			IdentityPubKey: r.pub,
			Enabled:        true,
			CreatedAt:      now,
			UpdatedAt:      now,
		}
	}

	return &stallFeedStore{
		relays:       m,
		state:        st,
		stateReadHit: make(chan struct{}, 64),
	}
}

func (s *stallFeedStore) GetActiveRelay(_ context.Context, id store.ID) (*store.Relay, error) {
	s.mu.RLock()
	r, ok := s.relays[id]
	s.mu.RUnlock()
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := *r
	return &cp, nil
}

func (s *stallFeedStore) ReadRelayState(_ context.Context, nowUnix int64) (*store.RelayFeedState, error) {
	s.mu.RLock()
	st := s.state
	st.ControllerTimeUnix = nowUnix
	s.mu.RUnlock()
	s.stateReads.Add(1)
	select {
	case s.stateReadHit <- struct{}{}:
	default:
	}
	return &st, nil
}

type stallObserver struct {
	mu       sync.Mutex
	outcomes []relayfeed.Outcome
}

func (o *stallObserver) ObserveFetchState(outcome relayfeed.Outcome) {
	o.mu.Lock()
	o.outcomes = append(o.outcomes, outcome)
	o.mu.Unlock()
}

func (o *stallObserver) snapshot() []relayfeed.Outcome {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]relayfeed.Outcome, len(o.outcomes))
	copy(out, o.outcomes)
	return out
}

type stubChallengeHandler struct {
	machinePub [controlproto.Ed25519PublicKeySize]byte
}

func (h *stubChallengeHandler) IssueChallenge(_ context.Context, in transport.IssueChallengeInput) (*controlv1.MachineChallenge, error) {
	var nonce [controlproto.NonceSize]byte
	nonce[0] = 0x42
	var attemptID [controlproto.AttemptIDSize]byte
	attemptID[0] = 0x24
	var bootEpoch [controlproto.BootEpochSize]byte
	bootEpoch[0] = 0x99
	return &controlv1.MachineChallenge{
		AttemptId:           attemptID[:],
		Nonce:               nonce[:],
		ControllerBootEpoch: bootEpoch[:],
		ControllerId:        stallControllerID,
		SelectedMajor:       in.SelectedVersion.Major,
		SelectedMinor:       in.SelectedVersion.Minor,
	}, nil
}

func (h *stubChallengeHandler) VerifyAndConsumeProof(_ context.Context, in transport.VerifyProofInput, admit transport.ProofAdmissionGate) (*transport.AuthenticatedSession, error) {
	rel, err := admit(h.machinePub)
	if err != nil {
		return nil, err
	}
	defer rel()
	return &transport.AuthenticatedSession{
		StreamID:        in.StreamID,
		MachinePubKey:   h.machinePub,
		NetworkID:       stallNetworkUUID,
		NodeID:          stallNodeUUID,
		SelectedVersion: in.SelectedVersion,
	}, nil
}

func (h *stubChallengeHandler) VerifyAndEnroll(context.Context, transport.VerifyEnrollInput, transport.ProofAdmissionGate) (*transport.EnrollAuthResult, error) {
	return nil, status.Error(codes.Unimplemented, "unused")
}

type stubNetmapStreamer struct {
	sent chan struct{}
}

func (s *stubNetmapStreamer) StreamNetmap(ctx context.Context, session *transport.AuthenticatedSession, _ *controlv1.SubscribeNetmapRequest, sender *transport.SubscriberSender) error {
	env := &controlv1.NetmapEnvelope{
		ProtocolMajor:   session.SelectedVersion.Major,
		ProtocolMinor:   session.SelectedVersion.Minor,
		NetworkId:       session.NetworkID,
		RecipientNodeId: session.NodeID,
		HistoryEpoch:    1,
		Seq:             1,
		BaseSeq:         0,
		PolicyRevision:  1,
		Payload: &controlv1.NetmapEnvelope_Snapshot{
			Snapshot: &controlv1.NetmapSnapshot{
				Self: &controlv1.SelfNode{
					NodeId:         session.NodeID,
					NetworkId:      session.NetworkID,
					LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
					NodePublicKey:  make([]byte, 32),
					Addresses:      []string{"100.64.0.1/32"},
				},
			},
		},
	}
	if err := sender.Send(env); err != nil {
		return err
	}
	if s.sent != nil {
		close(s.sent)
	}
	<-ctx.Done()
	return nil
}

type stallServerEnv struct {
	addr   string
	caPool *x509.CertPool
	srv    *transport.Server
	store  *stallFeedStore
	obs    *stallObserver
	ln     net.Listener
	cancel context.CancelFunc
	done   chan error
}

func generateLoopbackServerPKI(t *testing.T) (*x509.CertPool, tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "zedhub-ab05-ca"},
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
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: stallServerName},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{stallServerName},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(srvDER)
	if err != nil {
		t.Fatal(err)
	}
	return pool, tls.Certificate{
		Certificate: [][]byte{srvDER},
		PrivateKey:  srvKey,
		Leaf:        leaf,
	}
}

func startStallServer(t *testing.T, relays []stallRelayIdentity, feedCfgMod func(*relayfeed.Config), srvCfgMod func(*transport.ServerConfig)) *stallServerEnv {
	t.Helper()
	caPool, serverCert := generateLoopbackServerPKI(t)
	st := newStallFeedStore(t, relays)
	obs := &stallObserver{}

	fCfg := relayfeed.Config{
		ControllerID: stallControllerID,
		Store:        st,
		SourceIP:     transport.TrustedSourceIP,
		Observer:     obs,
	}
	if feedCfgMod != nil {
		feedCfgMod(&fCfg)
	}
	feedHandler, err := relayfeed.NewHandler(fCfg)
	if err != nil {
		t.Fatalf("relayfeed.NewHandler: %v", err)
	}

	sCfg := transport.ServerConfig{
		Certificates:      []tls.Certificate{serverCert},
		SourceAttribution: transport.SourceAttributionNone,
		RelayFeed:         feedHandler,
	}
	if srvCfgMod != nil {
		srvCfgMod(&sCfg)
	}
	srv, err := transport.NewServer(sCfg)
	if err != nil {
		t.Fatalf("transport.NewServer: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx, ln)
	}()

	env := &stallServerEnv{
		addr:   ln.Addr().String(),
		caPool: caPool,
		srv:    srv,
		store:  st,
		obs:    obs,
		ln:     ln,
		cancel: cancel,
		done:   done,
	}
	t.Cleanup(func() {
		cancel()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		_ = srv.Shutdown(shutCtx)
		if err := <-done; err != nil {
			t.Errorf("server ended with %v", err)
		}
		_ = ln.Close()
	})
	return env
}

// h2StallClient speaks minimal RFC 9113 HTTP/2 over TLS 1.3 so tests can
// advertise a tiny INITIAL_WINDOW_SIZE and withhold WINDOW_UPDATE frames.
type h2StallClient struct {
	conn *tls.Conn
}

type h2Frame struct {
	typ      byte
	flags    byte
	streamID uint32
	payload  []byte
}

func dialH2StallClient(t *testing.T, addr string, caPool *x509.CertPool, initialWindow uint32) *h2StallClient {
	t.Helper()
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		RootCAs:    caPool,
		ServerName: stallServerName,
		NextProtos: []string{"h2"},
	})
	if err != nil {
		t.Fatalf("tls.Dial: %v", err)
	}
	if cs := conn.ConnectionState(); cs.Version != tls.VersionTLS13 || cs.NegotiatedProtocol != "h2" {
		_ = conn.Close()
		t.Fatalf("unexpected TLS state: version=0x%x proto=%q", cs.Version, cs.NegotiatedProtocol)
	}
	t.Cleanup(func() { _ = conn.Close() })

	if _, err := conn.Write([]byte(stallH2Preface)); err != nil {
		t.Fatalf("write H2 preface: %v", err)
	}
	// SETTINGS_INITIAL_WINDOW_SIZE (id = 0x4).
	settings := make([]byte, 6)
	binary.BigEndian.PutUint16(settings[0:2], 0x0004)
	binary.BigEndian.PutUint32(settings[2:6], initialWindow)
	c := &h2StallClient{conn: conn}
	if err := c.writeFrame(h2FrameSettings, 0, 0, settings); err != nil {
		t.Fatalf("write SETTINGS: %v", err)
	}
	// Complete settings exchange before opening the stream.
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		f, err := c.readFrame()
		if err != nil {
			t.Fatalf("read initial SETTINGS: %v", err)
		}
		if f.typ == h2FrameSettings && f.flags&h2FlagAck == 0 {
			if err := c.writeFrame(h2FrameSettings, h2FlagAck, 0, nil); err != nil {
				t.Fatalf("write SETTINGS ACK: %v", err)
			}
			break
		}
	}
	_ = conn.SetReadDeadline(time.Time{})
	return c
}

func (c *h2StallClient) writeFrame(typ, flags byte, streamID uint32, payload []byte) error {
	hdr := make([]byte, 9)
	n := len(payload)
	hdr[0] = byte(n >> 16)
	hdr[1] = byte(n >> 8)
	hdr[2] = byte(n)
	hdr[3] = typ
	hdr[4] = flags
	binary.BigEndian.PutUint32(hdr[5:9], streamID&0x7fffffff)
	if _, err := c.conn.Write(hdr); err != nil {
		return err
	}
	if n == 0 {
		return nil
	}
	_, err := c.conn.Write(payload)
	return err
}

func (c *h2StallClient) readFrame() (h2Frame, error) {
	hdr := make([]byte, 9)
	if _, err := io.ReadFull(c.conn, hdr); err != nil {
		return h2Frame{}, err
	}
	length := int(hdr[0])<<16 | int(hdr[1])<<8 | int(hdr[2])
	var payload []byte
	if length > 0 {
		payload = make([]byte, length)
		if _, err := io.ReadFull(c.conn, payload); err != nil {
			return h2Frame{}, err
		}
	}
	return h2Frame{
		typ:      hdr[3],
		flags:    hdr[4],
		streamID: binary.BigEndian.Uint32(hdr[5:9]) & 0x7fffffff,
		payload:  payload,
	}, nil
}

// encodeLiteralHeader emits an RFC 7541 literal header field without indexing
// and without Huffman coding (names and values must be ASCII < 128 bytes).
func encodeLiteralHeader(dst []byte, name, value string) []byte {
	dst = append(dst, 0x00)
	dst = append(dst, byte(len(name)))
	dst = append(dst, name...)
	dst = append(dst, byte(len(value)))
	dst = append(dst, value...)
	return dst
}

func (c *h2StallClient) openFetchStateStream() error {
	var block []byte
	block = encodeLiteralHeader(block, ":method", "POST")
	block = encodeLiteralHeader(block, ":scheme", "https")
	block = encodeLiteralHeader(block, ":path", "/zedhub.relay.v1.RelayControlService/FetchState")
	block = encodeLiteralHeader(block, ":authority", stallServerName)
	block = encodeLiteralHeader(block, "content-type", "application/grpc")
	block = encodeLiteralHeader(block, "te", "trailers")
	return c.writeFrame(h2FrameHeaders, h2FlagEndHeaders, 1, block)
}

func (c *h2StallClient) sendGRPCMessage(msg proto.Message, endStream bool) error {
	raw, err := proto.Marshal(msg)
	if err != nil {
		return err
	}
	frame := make([]byte, 5+len(raw))
	frame[0] = 0
	binary.BigEndian.PutUint32(frame[1:5], uint32(len(raw)))
	copy(frame[5:], raw)
	var flags byte
	if endStream {
		flags = h2FlagEndStream
	}
	return c.writeFrame(h2FrameData, flags, 1, frame)
}

func (c *h2StallClient) recvChallenge(t *testing.T) *relayv1.RelayChallenge {
	t.Helper()
	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer func() { _ = c.conn.SetReadDeadline(time.Time{}) }()
	var data []byte
	for {
		f, err := c.readFrame()
		if err != nil {
			t.Fatalf("readFrame waiting for challenge: %v", err)
		}
		switch f.typ {
		case h2FrameData:
			if f.streamID == 1 {
				data = append(data, f.payload...)
				if len(data) >= 5 {
					msgLen := int(binary.BigEndian.Uint32(data[1:5]))
					if len(data) >= 5+msgLen {
						var resp relayv1.FetchStateResponse
						if err := proto.Unmarshal(data[5:5+msgLen], &resp); err != nil {
							t.Fatalf("unmarshal challenge: %v", err)
						}
						ch := resp.GetChallenge()
						if ch == nil {
							t.Fatalf("expected challenge payload, got %v", resp.Payload)
						}
						return ch
					}
				}
			}
		case h2FrameRstStream, h2FrameGoAway:
			t.Fatalf("stream ended before challenge: frame type=%d", f.typ)
		}
	}
}

// sendHelloAndChallenge sends RelayHello and returns the RelayChallenge.
func (c *h2StallClient) sendHelloAndChallenge(t *testing.T, relayID store.ID) *relayv1.RelayChallenge {
	t.Helper()
	if err := c.openFetchStateStream(); err != nil {
		t.Fatalf("openFetchStateStream: %v", err)
	}
	err := c.sendGRPCMessage(&relayv1.FetchStateRequest{
		Payload: &relayv1.FetchStateRequest_Hello{
			Hello: &relayv1.RelayHello{
				RelayId:      relayID.String(),
				MinimumMajor: relayproto.SupportedProtocolMajor,
				MaximumMajor: relayproto.SupportedProtocolMajor,
				MinimumMinor: relayproto.SupportedProtocolMinorMin,
				MaximumMinor: relayproto.SupportedProtocolMinorMax,
			},
		},
	}, false)
	if err != nil {
		t.Fatalf("send hello: %v", err)
	}
	return c.recvChallenge(t)
}

func (c *h2StallClient) sendProof(t *testing.T, relay stallRelayIdentity, ch *relayv1.RelayChallenge) {
	t.Helper()
	var nonce [relayproto.NonceSize]byte
	copy(nonce[:], ch.GetNonce())
	sig, err := relayproto.SignChallenge(relay.priv, relayproto.ChallengeTranscriptParams{
		ControllerID:  ch.GetControllerId(),
		RelayID:       relay.id.String(),
		Nonce:         nonce,
		SelectedMajor: ch.GetSelectedMajor(),
		SelectedMinor: ch.GetSelectedMinor(),
	})
	if err != nil {
		t.Fatalf("SignChallenge: %v", err)
	}
	err = c.sendGRPCMessage(&relayv1.FetchStateRequest{
		Payload: &relayv1.FetchStateRequest_Proof{
			Proof: &relayv1.RelayProof{Signature: sig[:]},
		},
	}, true)
	if err != nil {
		t.Fatalf("send proof: %v", err)
	}
}

// waitServerTermination drains incoming frames WITHOUT sending WINDOW_UPDATE
// or PING ACK until the server sends RST_STREAM, GOAWAY, END_STREAM HEADERS,
// or closes the connection. Returns a label describing how the server ended it.
func (c *h2StallClient) waitServerTermination(deadline time.Duration) (string, error) {
	_ = c.conn.SetReadDeadline(time.Now().Add(deadline))
	defer func() { _ = c.conn.SetReadDeadline(time.Time{}) }()
	var dataBytes int
	for {
		f, err := c.readFrame()
		if err != nil {
			return fmt.Sprintf("conn_closed(d=%d)", dataBytes), err
		}
		switch f.typ {
		case h2FrameData:
			if f.streamID == 1 {
				dataBytes += len(f.payload)
			}
		case h2FrameRstStream:
			if f.streamID == 1 {
				var code uint32
				if len(f.payload) >= 4 {
					code = binary.BigEndian.Uint32(f.payload[:4])
				}
				return fmt.Sprintf("rst_stream:%d(d=%d)", code, dataBytes), nil
			}
		case h2FrameGoAway:
			var code uint32
			if len(f.payload) >= 8 {
				code = binary.BigEndian.Uint32(f.payload[4:8])
			}
			return fmt.Sprintf("goaway:%d(d=%d)", code, dataBytes), nil
		case h2FrameHeaders:
			if f.streamID == 1 && f.flags&h2FlagEndStream != 0 {
				return fmt.Sprintf("trailers_end(d=%d)", dataBytes), nil
			}
		}
	}
}

func fetchWithProductionClient(t *testing.T, addr string, caPool *x509.CertPool, relay stallRelayIdentity) error {
	t.Helper()
	client, err := feed.NewClient(feed.Config{
		RelayID:       relay.id.String(),
		ControllerID:  stallControllerID,
		ControllerURL: "https://" + addr,
		RootCAs:       caPool,
		Signer:        stallSigner{relay.priv},
		Verifier:      relaytoken.NewVerifier(),
		Codec:         relayproto.Codec{},
	})
	if err != nil {
		t.Fatalf("feed.NewClient: %v", err)
	}
	return client.FetchOnce(t.Context())
}

func probeRawFetchStateError(t *testing.T, addr string, caPool *x509.CertPool, relay stallRelayIdentity) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	cc, err := grpc.NewClient(
		"passthrough:///"+addr,
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			MinVersion: tls.VersionTLS13,
			MaxVersion: tls.VersionTLS13,
			RootCAs:    caPool,
			ServerName: stallServerName,
			NextProtos: []string{"h2"},
		})),
		grpc.WithDefaultCallOptions(
			grpc.ForceCodecV2(relayproto.Codec{}),
			grpc.MaxCallRecvMsgSize(relayproto.MaxStateMessageBytes),
			grpc.MaxCallSendMsgSize(relayproto.MaxHelloMessageBytes),
		),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cc.Close() }()
	client := relayv1.NewRelayControlServiceClient(cc)
	stream, err := client.FetchState(ctx)
	if err != nil {
		return err
	}
	if err := stream.Send(&relayv1.FetchStateRequest{
		Payload: &relayv1.FetchStateRequest_Hello{
			Hello: &relayv1.RelayHello{
				RelayId:      relay.id.String(),
				MinimumMajor: relayproto.SupportedProtocolMajor,
				MaximumMajor: relayproto.SupportedProtocolMajor,
				MinimumMinor: relayproto.SupportedProtocolMinorMin,
				MaximumMinor: relayproto.SupportedProtocolMinorMax,
			},
		},
	}); err != nil {
		if _, recvErr := stream.Recv(); recvErr != nil {
			return recvErr
		}
		return err
	}
	_, err = stream.Recv()
	return err
}

func assertRefusedWithoutDetail(t *testing.T, err error, relay stallRelayIdentity, obs *stallObserver) {
	t.Helper()
	st, ok := status.FromError(err)
	if !ok || st.Code() != codes.ResourceExhausted {
		t.Fatalf("expected ResourceExhausted, got %v (outcomes=%v)", err, obs.snapshot())
	}
	if len(st.Details()) != 0 {
		t.Fatalf("expected zero status details, got %v", st.Details())
	}
	msg := st.Message()
	if msg != "relay state feed capacity exhausted" {
		t.Fatalf("unexpected refusal message: %q", msg)
	}
	if strings.Contains(msg, relay.id.String()) || strings.Contains(msg, stallControllerID) {
		t.Fatalf("AB-21: refusal leaked identifiers: %q", msg)
	}
}

func compactGoroutineSummary() string {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	blocks := strings.Split(string(buf[:n]), "\n\n")
	var out []string
	for _, b := range blocks {
		if strings.Contains(b, "compactGoroutineSummary") {
			continue
		}
		if strings.Contains(b, "Shutdown") || strings.Contains(b, "handler_server") || strings.Contains(b, "Server.ServeHTTP") || strings.Contains(b, "relayfeed") || strings.Contains(b, "writeDataFromHandler") || strings.Contains(b, "responseWriter") {
			lines := strings.Split(b, "\n")
			var short []string
			for i := 1; i < len(lines); i += 2 {
				fn := lines[i]
				if idx := strings.IndexByte(fn, '('); idx > 0 {
					fn = fn[:idx]
				}
				if idx := strings.LastIndexByte(fn, '/'); idx >= 0 {
					fn = fn[idx+1:]
				}
				short = append(short, fn)
				if len(short) >= 4 {
					break
				}
			}
			out = append(out, strings.Split(lines[0], " ")[1]+":"+strings.Join(short, ">"))
		}
	}
	return strings.Join(out, " | ")
}

func TestAB05_RelayFeed_StalledDuringStateSend(t *testing.T) {
	t.Parallel()
	r1 := newStallRelayIdentity(t, 1)
	r2 := newStallRelayIdentity(t, 2)
	// Production settings, except for a single slot.
	env := startStallServer(t, []stallRelayIdentity{r1, r2}, func(c *relayfeed.Config) { c.MaxConcurrent = 1 }, nil)

	c := dialH2StallClient(t, env.addr, env.caPool, stallH2Window)
	ch := c.sendHelloAndChallenge(t, r1.id)
	start := time.Now()
	c.sendProof(t, r1, ch)

	// Confirm the handler authenticated r1 and entered the state send path.
	select {
	case <-env.store.stateReadHit:
	case <-time.After(3 * time.Second):
		t.Fatal("ReadRelayState was not reached after valid proof")
	}

	// FetchState has returned by now, but its response is not written: the slot stays in use.
	time.Sleep(500 * time.Millisecond)
	assertRefusedWithoutDetail(t, probeRawFetchStateError(t, env.addr, env.caPool, r2), r2, env.obs)

	// Server must end the stalled state send by its own deadline without WINDOW_UPDATE.
	reason, termErr := c.waitServerTermination(14 * time.Second)
	elapsed := time.Since(start)
	t.Logf("stalled-during-state-send ended by %s in %s (err=%v)", reason, elapsed, termErr)
	if errors.Is(termErr, context.DeadlineExceeded) {
		t.Fatalf("server did not end stalled state send within 14s")
	}
	if ne, ok := termErr.(net.Error); ok && ne.Timeout() {
		t.Fatalf("server did not end stalled state send within 14s: %v", termErr)
	}
	if elapsed > 14*time.Second {
		t.Fatalf("stalled state send took %s, expected near 10s-12s deadline", elapsed)
	}
	if !strings.HasPrefix(reason, "rst_stream:") {
		t.Fatalf("expected server RST_STREAM termination on stalled state send, got %s (err=%v)", reason, termErr)
	}

	// Another relay can fetch cleanly after the stalled stream ends.
	if err := fetchWithProductionClient(t, env.addr, env.caPool, r2); err != nil {
		t.Fatalf("relay r2 could not fetch after stalled state send ended: %v", err)
	}
}

func TestAB05_RelayFeed_StalledAfterHello(t *testing.T) {
	t.Parallel()
	r1 := newStallRelayIdentity(t, 10)
	r2 := newStallRelayIdentity(t, 11)
	env := startStallServer(t, []stallRelayIdentity{r1, r2}, func(c *relayfeed.Config) {
		c.MaxConcurrent = 1
	}, nil)

	c := dialH2StallClient(t, env.addr, env.caPool, stallH2Window)
	start := time.Now()
	_ = c.sendHelloAndChallenge(t, r1.id)

	// While r1 stalls after hello (never sends proof), r2 must be refused quickly.
	probeStart := time.Now()
	probeErr := probeRawFetchStateError(t, env.addr, env.caPool, r2)
	if elapsed := time.Since(probeStart); elapsed > time.Second {
		t.Fatalf("refusal took %s, expected immediate rejection", elapsed)
	}
	assertRefusedWithoutDetail(t, probeErr, r2, env.obs)

	reason, termErr := c.waitServerTermination(14 * time.Second)
	elapsed := time.Since(start)
	t.Logf("stalled-after-hello ended by %s in %s (err=%v)", reason, elapsed, termErr)
	if ne, ok := termErr.(net.Error); ok && ne.Timeout() {
		t.Fatalf("server did not end stalled-after-hello exchange within 14s: %v", termErr)
	}
	if elapsed > 14*time.Second {
		t.Fatalf("stalled-after-hello took %s, expected near 10s-12s deadline", elapsed)
	}

	// Slot must now be free so r2 can fetch the full state.
	if err := fetchWithProductionClient(t, env.addr, env.caPool, r2); err != nil {
		t.Fatalf("relay r2 could not fetch after stalled-after-hello slot expired: %v", err)
	}
}

func TestAB05_RelayFeed_All16SlotsHeldAndConnectWorks(t *testing.T) {
	t.Parallel()
	const slots = relayfeed.DefaultMaxConcurrentExchanges
	if slots != 16 {
		t.Fatalf("unexpected DefaultMaxConcurrentExchanges=%d, want 16", slots)
	}
	relays := make([]stallRelayIdentity, slots+1)
	for i := range relays {
		relays[i] = newStallRelayIdentity(t, byte(20+i))
	}

	var machinePub [controlproto.Ed25519PublicKeySize]byte
	machinePub[0] = 0x77
	netmapSent := make(chan struct{})
	// Production relayfeed defaults (MaxConcurrent=16, ExchangeTimeout=10s, GlobalRatePerSec=32).
	env := startStallServer(t, relays, nil, func(s *transport.ServerConfig) {
		s.ChallengeHandler = &stubChallengeHandler{machinePub: machinePub}
		s.NetmapStreamer = &stubNetmapStreamer{sent: netmapSent}
	})

	clients := make([]*h2StallClient, slots)
	start := time.Now()
	for i := 0; i < slots; i++ {
		c := dialH2StallClient(t, env.addr, env.caPool, stallH2Window)
		// Stall after hello (before proof) so each FetchState call holds its
		// limiter slot until the server's own 10 s exchange deadline.
		_ = c.sendHelloAndChallenge(t, relays[i].id)
		clients[i] = c
	}

	// 17th relay must be refused quickly and without detail.
	extra := relays[slots]
	probeStart := time.Now()
	probeErr := probeRawFetchStateError(t, env.addr, env.caPool, extra)
	if elapsed := time.Since(probeStart); elapsed > time.Second {
		t.Fatalf("17th relay refusal took %s, expected immediate rejection", elapsed)
	}
	assertRefusedWithoutDetail(t, probeErr, extra, env.obs)

	// Agents' Connect stream on the same server must keep working unaffected.
	cc, err := grpc.NewClient(
		"passthrough:///"+env.addr,
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			MinVersion: tls.VersionTLS13,
			MaxVersion: tls.VersionTLS13,
			RootCAs:    env.caPool,
			ServerName: stallServerName,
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

	ctrlCtx, ctrlCancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer ctrlCancel()
	ctrlStream, err := controlv1.NewControlServiceClient(cc).Connect(ctrlCtx)
	if err != nil {
		t.Fatalf("agent Connect failed while relay feed full: %v", err)
	}
	if err := ctrlStream.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Hello{
			Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 0},
		},
	}); err != nil {
		t.Fatalf("agent hello send: %v", err)
	}
	helloResp, err := ctrlStream.Recv()
	if err != nil || helloResp.GetHello().GetSelectedMinor() != 0 {
		t.Fatalf("agent hello recv = (%v, %v)", helloResp, err)
	}
	if err := ctrlStream.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_ChallengeRequest{
			ChallengeRequest: &controlv1.IssueMachineChallengeRequest{
				MachinePublicKey: machinePub[:],
				Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
				NetworkId:        stallNetworkUUID,
				NodeId:           stallNodeUUID,
			},
		},
	}); err != nil {
		t.Fatalf("agent challenge request: %v", err)
	}
	chalResp, err := ctrlStream.Recv()
	if err != nil || chalResp.GetChallenge() == nil {
		t.Fatalf("agent challenge recv = (%v, %v)", chalResp, err)
	}
	if err := ctrlStream.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Proof{
			Proof: &controlv1.ProveMachineChallengeRequest{
				AttemptId:        chalResp.GetChallenge().GetAttemptId(),
				MachinePublicKey: machinePub[:],
				Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
				NetworkId:        stallNetworkUUID,
				NodeId:           stallNodeUUID,
				SelectedMajor:    1,
				SelectedMinor:    0,
				Signature:        make([]byte, controlproto.Ed25519SignatureSize),
			},
		},
	}); err != nil {
		t.Fatalf("agent proof send: %v", err)
	}
	proofResp, err := ctrlStream.Recv()
	if err != nil || proofResp.GetProofResult() == nil {
		t.Fatalf("agent proof recv = (%v, %v)", proofResp, err)
	}
	if err := ctrlStream.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_NetmapRequest{
			NetmapRequest: &controlv1.SubscribeNetmapRequest{
				ProtocolMajor: 1,
				ProtocolMinor: 0,
			},
		},
	}); err != nil {
		t.Fatalf("agent netmap subscribe: %v", err)
	}
	snapResp, err := ctrlStream.Recv()
	if err != nil || snapResp.GetNetmap().GetSnapshot() == nil {
		t.Fatalf("agent snapshot recv = (%v, %v)", snapResp, err)
	}
	ctrlCancel()

	// Wait for the server's own deadline to release the 16 held slots.
	for i, c := range clients {
		rem := 14*time.Second - time.Since(start)
		if rem < time.Second {
			rem = time.Second
		}
		reason, termErr := c.waitServerTermination(rem)
		if ne, ok := termErr.(net.Error); ok && ne.Timeout() {
			t.Fatalf("stalled relay %d not ended by deadline (reason=%s err=%v)", i, reason, termErr)
		}
	}

	// All 16 slots should now be usable again.
	if err := fetchWithProductionClient(t, env.addr, env.caPool, extra); err != nil {
		t.Fatalf("17th relay could not fetch after 16 slots freed: %v", err)
	}
}

func TestAB05_RelayFeed_ShutdownWhileStalledNoLeak(t *testing.T) {
	// Not parallel so runtime.NumGoroutine measures only this test's server and client.
	t.Run("after_hello", func(t *testing.T) { checkShutdownWhileStalled(t, false) })
	t.Run("during_state_send", func(t *testing.T) { checkShutdownWhileStalled(t, true) })
}

func checkShutdownWhileStalled(t *testing.T, sendState bool) {
	t.Helper()
	r1 := newStallRelayIdentity(t, 50)
	// This test owns shutdown directly to avoid calling Shutdown concurrently with t.Cleanup.
	caPool, serverCert := generateLoopbackServerPKI(t)
	st := newStallFeedStore(t, []stallRelayIdentity{r1})
	obs := &stallObserver{}
	feedHandler, err := relayfeed.NewHandler(relayfeed.Config{
		ControllerID: stallControllerID,
		Store:        st,
		SourceIP:     transport.TrustedSourceIP,
		Observer:     obs,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := transport.NewServer(transport.ServerConfig{
		Certificates:      []tls.Certificate{serverCert},
		SourceAttribution: transport.SourceAttributionNone,
		RelayFeed:         feedHandler,
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()
	env := &stallServerEnv{
		addr:   ln.Addr().String(),
		caPool: caPool,
		srv:    srv,
		store:  st,
		obs:    obs,
		ln:     ln,
		cancel: cancel,
		done:   done,
	}

	// Warm up TLS and gRPC pools before capturing baseline goroutine count.
	if err := fetchWithProductionClient(t, env.addr, env.caPool, r1); err != nil {
		t.Fatalf("warmup fetch: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	c := dialH2StallClient(t, env.addr, env.caPool, stallH2Window)
	ch := c.sendHelloAndChallenge(t, r1.id)
	if sendState {
		c.sendProof(t, r1, ch)
		time.Sleep(500 * time.Millisecond) // let the response block on the client's window
	}

	// Shut down the server while the stalled exchange is still open.
	env.cancel()
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer shutCancel()
	shutStart := time.Now()
	shutErrCh := make(chan error, 1)
	go func() {
		shutErrCh <- env.srv.Shutdown(shutCtx)
	}()
	var shutErr error
	select {
	case shutErr = <-shutErrCh:
	case <-time.After(4 * time.Second):
		summary := compactGoroutineSummary()
		obs := env.obs.snapshot()
		_ = c.conn.Close() // unblock t.Cleanup so the failure prints cleanly
		t.Fatalf("Shutdown>4s obs=%v g=%s", obs, summary)
	}
	shutElapsed := time.Since(shutStart)
	if shutElapsed > 3*time.Second {
		t.Fatalf("Shutdown(2s) took %s err=%v obs=%v", shutElapsed.Round(10*time.Millisecond), shutErr, env.obs.snapshot())
	}

	select {
	case err := <-env.done:
		if err != nil {
			t.Fatalf("server ended with %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("srv.Serve blocked >2s after Shutdown (shutErr=%v, outcomes=%v)", shutErr, env.obs.snapshot())
	}
	_ = env.ln.Close()

	settleDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(settleDeadline) {
		if runtime.NumGoroutine() <= baseGoroutines {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	after := runtime.NumGoroutine()
	if after > baseGoroutines {
		t.Fatalf("goroutine leak after Shutdown: before=%d after=%d shutErr=%v elapsed=%s g=%s",
			baseGoroutines, after, shutErr, shutElapsed, compactGoroutineSummary())
	}
}
