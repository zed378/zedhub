// Package relayclient manages outbound TLS 1.3 relay forwarding connections
// for zedhubd (P2-05, ADR-164, ADR-165, ADR-168, ADR-176 to ADR-179).
//
// Relaying, relay tokens, and the relay feed are part of an unreleased phase.
package relayclient

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/big"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/diag"
	"github.com/zed378/zedhub/internal/relayproto"
	"github.com/zed378/zedhub/internal/relaytoken"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

const (
	// RelayIDSize is the binary UUID width identifying a relay (16 B).
	RelayIDSize = 16
	// PeerKeySize is the WireGuard public key width (32 B).
	PeerKeySize = relayproto.RelayNodePubKeySize

	// Initial values from P2-05 section 13.7 and ADR-179.
	defaultDialTimeout       = 10 * time.Second
	defaultHandshakeTimeout  = 10 * time.Second
	defaultWriteTimeout      = 5 * time.Second
	defaultCloseWriteTimeout = 1 * time.Second
	defaultKeepaliveInterval = 20 * time.Second
	defaultDeadPeerTimeout   = 60 * time.Second
	defaultRenewMargin       = 60 * time.Second
	defaultRenewJitterMax    = 15 * time.Second
	defaultInboundQueueSize  = 256
	defaultOutboundQueueSize = 64
	defaultCtrlQueueSize     = 16
	defaultMaxPairsPerRelay  = 49
)

// Fixed sentinel errors without input bytes, tokens, keys, or IDs (P2-05 §22.1, AB-21).
var (
	ErrInvalidConfig         = errors.New("relayclient: invalid configuration")
	ErrInvalidRelayEntry     = errors.New("relayclient: invalid relay entry")
	ErrInvalidPeer           = errors.New("relayclient: invalid peer")
	ErrInvalidPacket         = errors.New("relayclient: invalid packet")
	ErrClosed                = errors.New("relayclient: client closed")
	ErrNotConnected          = errors.New("relayclient: relay not connected")
	ErrPairNotAdmitted       = errors.New("relayclient: pair not admitted")
	ErrSendQueueFull         = errors.New("relayclient: send queue full")
	ErrProxyFailed           = errors.New("relayclient: proxy failed")
	ErrTLSFailed             = errors.New("relayclient: tls failed")
	ErrAuthFailed            = errors.New("relayclient: authentication failed")
	ErrStateStale            = errors.New("relayclient: relay state stale")
	ErrControllerUnreachable = errors.New("relayclient: controller unreachable")
	ErrCapacity              = errors.New("relayclient: relay capacity reached")
	ErrPairRefused           = errors.New("relayclient: pair refused")
	ErrProtocolError         = errors.New("relayclient: protocol error")
	ErrDialFailed            = errors.New("relayclient: dial failed")
)

// ConnState reports the sanitized connection state for one relay (P2-05 §22.1).
type ConnState string

const (
	StateDisconnected ConnState = "disconnected"
	StateConnecting   ConnState = "connecting"
	StateConnected    ConnState = "connected"
	StateFailed       ConnState = "failed"
	StateAuthRefused  ConnState = "auth-refused"
)

// TokenFetcher requests single-use controller-signed relay tokens (ADR-164, ADR-165).
// Implemented by *control.Client.
type TokenFetcher interface {
	RequestRelayTokens(ctx context.Context, relayID string, destNodeIDs []string) ([]relaytoken.Token, error)
}

// ProofSigner builds and signs the canonical relayproto proof transcript
// without exposing the machine private key (ADR-176, P2-05 section 13.4).
type ProofSigner interface {
	SignRelayProof(params relayproto.ProofTranscriptParams) ([relayproto.SignatureSize]byte, error)
}

// RelayPacket carries one inbound WireGuard ciphertext packet from an admitted
// peer on one relay connection. Formatting redacts all fields (AB-21).
type RelayPacket struct {
	RelayID [RelayIDSize]byte
	PeerKey [PeerKeySize]byte
	Data    []byte
}

func (RelayPacket) String() string             { return diag.Redacted }
func (RelayPacket) GoString() string           { return diag.Redacted }
func (RelayPacket) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (RelayPacket) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

// Config configures a Client. Formatting redacts embedded interfaces, trust
// roots, and proxy configuration (AB-21).
type Config struct {
	NetworkID         string
	SourceNodeID      string
	TokenFetcher      TokenFetcher
	ProofSigner       ProofSigner
	RootCAs           *x509.CertPool
	Proxy             *control.ProxyConfig
	DialTimeout       time.Duration
	HandshakeTimeout  time.Duration
	WriteTimeout      time.Duration
	KeepaliveInterval time.Duration
	DeadPeerTimeout   time.Duration
	RenewMargin       time.Duration
	InboundQueueSize  int
	OutboundQueueSize int
	MaxRelays         int
	Now               func() time.Time
	// BackoffJitter returns a delay in [0, capDur]. Defaults to crypto/rand full jitter (ADR-046).
	BackoffJitter func(capDur time.Duration) time.Duration
	// RenewJitter returns a lead duration in [0, maxJitter]. Defaults to crypto/rand.
	RenewJitter func(maxJitter time.Duration) time.Duration
	// Wait sleeps d or returns early on ctx.Done(). Defaults to time.NewTimer.
	Wait func(ctx context.Context, d time.Duration) error
	// Dialer optionally overrides direct TCP dialing when Proxy is nil (tests).
	// It is ignored whenever Proxy != nil (ADR-050, ADR-081, AB-10).
	Dialer func(ctx context.Context, network, addr string) (net.Conn, error)
	// AuthorizedPeer reports whether the current netmap contains the peer. The
	// relay delivers the first packet of a peer before this node holds a pair for
	// it (ADR-178), so such a packet is passed on only for an authorized peer.
	// Without it only admitted pairs are delivered. It must not block.
	AuthorizedPeer func(peerKey [PeerKeySize]byte) bool
	// OnPairExpiring is called when an admitted pair enters its renewal window
	// (P2-05 section 22.1 item 4). It must not block.
	OnPairExpiring func(relayID [RelayIDSize]byte, peerKey [PeerKeySize]byte, sessionMax time.Time)
}

func (Config) String() string             { return diag.Redacted }
func (Config) GoString() string           { return diag.Redacted }
func (Config) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (Config) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

// Client multiplexes directed peer pairs across one outbound TLS 1.3 connection
// per relay (ADR-164, ADR-168, P2-05 section 22.1).
type Client struct {
	cfg     Config
	rootCAs *x509.CertPool
	packets chan RelayPacket // bounded; never closed
	changes chan struct{}

	ctx        context.Context
	cancel     context.CancelFunc
	tokenCoord *tokenCoordinator

	mu          sync.RWMutex
	closed      bool
	sessions    map[[RelayIDSize]byte]*relaySession
	sessionView atomic.Pointer[map[[RelayIDSize]byte]*relaySession]

	droppedInbound  atomic.Uint64
	droppedOutbound atomic.Uint64
}

func (*Client) String() string             { return diag.Redacted }
func (*Client) GoString() string           { return diag.Redacted }
func (*Client) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (*Client) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

// New validates cfg and creates a Client. RootCAs is cloned when provided; nil
// verifies relays against OS system roots (ADR-177).
func New(cfg Config) (*Client, error) {
	if err := controlproto.ValidateCanonicalUUID(cfg.NetworkID); err != nil {
		return nil, ErrInvalidConfig
	}
	if err := controlproto.ValidateCanonicalUUID(cfg.SourceNodeID); err != nil {
		return nil, ErrInvalidConfig
	}
	if cfg.TokenFetcher == nil || cfg.ProofSigner == nil {
		return nil, ErrInvalidConfig
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = defaultDialTimeout
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = defaultHandshakeTimeout
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = defaultWriteTimeout
	}
	if cfg.KeepaliveInterval <= 0 {
		cfg.KeepaliveInterval = defaultKeepaliveInterval
	}
	if cfg.DeadPeerTimeout <= 0 {
		cfg.DeadPeerTimeout = defaultDeadPeerTimeout
	}
	if cfg.RenewMargin <= 0 {
		cfg.RenewMargin = defaultRenewMargin
	}
	if cfg.InboundQueueSize <= 0 {
		cfg.InboundQueueSize = defaultInboundQueueSize
	}
	if cfg.OutboundQueueSize <= 0 {
		cfg.OutboundQueueSize = defaultOutboundQueueSize
	}
	if cfg.MaxRelays <= 0 {
		cfg.MaxRelays = controlproto.MaxEnabledRelays
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.BackoffJitter == nil {
		cfg.BackoffJitter = cryptoRandDuration
	}
	if cfg.RenewJitter == nil {
		cfg.RenewJitter = cryptoRandDuration
	}
	if cfg.Wait == nil {
		cfg.Wait = timerWait
	}

	var rootCAs *x509.CertPool
	if cfg.RootCAs != nil {
		rootCAs = cfg.RootCAs.Clone()
	}
	cfg.RootCAs = nil

	ctx, cancel := context.WithCancel(context.Background())
	return &Client{
		cfg:     cfg,
		rootCAs: rootCAs,
		packets: make(chan RelayPacket, cfg.InboundQueueSize),
		changes: make(chan struct{}, 1),
		ctx:     ctx,
		cancel:  cancel,
		tokenCoord: newTokenCoordinator(
			ctx,
			cfg.TokenFetcher,
			cfg.NetworkID,
			cfg.SourceNodeID,
			cfg.DialTimeout,
			cfg.Now,
			cfg.Wait,
			cfg.BackoffJitter,
		),
		sessions: make(map[[RelayIDSize]byte]*relaySession),
	}, nil
}

// Packets returns the bounded inbound packet channel. The channel is never
// closed; callers should also select on their own cancellation context.
func (c *Client) Packets() <-chan RelayPacket {
	return c.packets
}

// Changes signals that a pair or a connection may have changed. Capacity 1, coalesced, never closed. One consumer.
func (c *Client) Changes() <-chan struct{} {
	return c.changes
}

func (c *Client) signalChange() {
	select {
	case c.changes <- struct{}{}:
	default:
	}
}

// DroppedInbound returns the count of inbound DATA_RECV packets dropped because
// the peer was neither admitted nor authorized or the bounded inbound queue was full.
func (c *Client) DroppedInbound() uint64 {
	return c.droppedInbound.Load()
}

// DroppedOutbound returns the count of outbound packets refused because the
// bounded outbound queue was full.
func (c *Client) DroppedOutbound() uint64 {
	return c.droppedOutbound.Load()
}

// ConnectionState returns the sanitized connection state for relayID.
func (c *Client) ConnectionState(relayID [RelayIDSize]byte) ConnState {
	c.mu.RLock()
	s := c.sessions[relayID]
	c.mu.RUnlock()
	if s == nil {
		return StateDisconnected
	}
	return s.state()
}

// PairAdmitted reports whether packets for peerKey can be sent over relayID now.
func (c *Client) PairAdmitted(relayID [RelayIDSize]byte, peerKey [PeerKeySize]byte) bool {
	view := c.sessionView.Load()
	if view == nil || relayID == ([RelayIDSize]byte{}) || peerKey == ([PeerKeySize]byte{}) {
		return false
	}
	s := (*view)[relayID]
	if s == nil {
		return false
	}
	_, err := s.admittedConn(peerKey)
	return err == nil
}

// EnsurePair ensures that the directed pair (self -> peerNodeKey/peerNodeID) is
// admitted on the single TLS 1.3 connection to relay (ADR-164).
func (c *Client) EnsurePair(ctx context.Context, relay *controlv1.RelayEntry, peerNodeKey [PeerKeySize]byte, peerNodeID string) error {
	if ctx == nil {
		return ErrInvalidConfig
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := controlproto.ValidateRelayEntry(relay); err != nil {
		return ErrInvalidRelayEntry
	}
	if peerNodeKey == ([PeerKeySize]byte{}) {
		return ErrInvalidPeer
	}
	if err := controlproto.ValidateCanonicalUUID(peerNodeID); err != nil || peerNodeID == c.cfg.SourceNodeID {
		return ErrInvalidPeer
	}
	relayID, err := parseCanonicalUUIDBytes(relay.RelayId)
	if err != nil {
		return ErrInvalidRelayEntry
	}

	s, err := c.getOrCreateSession(relayID, relay)
	if err != nil {
		return err
	}
	return s.ensurePair(ctx, peerNodeKey, peerNodeID)
}

// ClosePair removes peerKey from relayID's session. Closing the last pair on a
// relay closes that relay's connection cleanly.
func (c *Client) ClosePair(relayID [RelayIDSize]byte, peerKey [PeerKeySize]byte) {
	c.mu.RLock()
	s := c.sessions[relayID]
	c.mu.RUnlock()
	if s == nil {
		return
	}
	s.closePair(peerKey)
}

// SendPacket copies pkt and enqueues it without blocking for an admitted pair
// on relayID's active connection. Matches wg.RelaySender.
func (c *Client) SendPacket(relayID [RelayIDSize]byte, peerKey [PeerKeySize]byte, pkt []byte) error {
	if relayID == ([RelayIDSize]byte{}) || peerKey == ([PeerKeySize]byte{}) {
		return ErrInvalidPeer
	}
	if len(pkt) < relayproto.MinRelayPacketBytes || len(pkt) > relayproto.MaxRelayPacketBytes {
		return ErrInvalidPacket
	}
	c.mu.RLock()
	if c.closed {
		c.mu.RUnlock()
		return ErrClosed
	}
	s := c.sessions[relayID]
	c.mu.RUnlock()
	if s == nil {
		return ErrNotConnected
	}
	return s.sendPacket(peerKey, pkt)
}

// Close cancels all relay sessions, closes active connections, and waits for
// every goroutine to exit before returning. Safe to call more than once.
func (c *Client) Close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	c.sessionView.Store(nil)
	sessions := make([]*relaySession, 0, len(c.sessions))
	for _, s := range c.sessions {
		sessions = append(sessions, s)
	}
	c.sessions = make(map[[RelayIDSize]byte]*relaySession)
	c.mu.Unlock()
	c.cancel()
	c.signalChange()

	for _, s := range sessions {
		s.stopAndWait()
	}
	c.tokenCoord.stopAndWait()
}

func (c *Client) getOrCreateSession(relayID [RelayIDSize]byte, relay *controlv1.RelayEntry) (*relaySession, error) {
	// A relay can leave the map or change its address. Its idle session must not
	// block the new entry or hold a slot. Retired sessions are joined after the
	// client lock is released.
	var retired *relaySession
	defer func() {
		if retired != nil {
			retired.stopAndWait()
		}
	}()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, ErrClosed
	}
	if s, ok := c.sessions[relayID]; ok {
		if sameRelayEntry(s.entry, relay) {
			return s, nil
		}
		if !s.idle() {
			return nil, ErrInvalidRelayEntry
		}
		retired = s
		delete(c.sessions, relayID)
	}
	if len(c.sessions) >= c.cfg.MaxRelays {
		for id, s := range c.sessions {
			if s.idle() {
				retired = s
				delete(c.sessions, id)
				break
			}
		}
		if len(c.sessions) >= c.cfg.MaxRelays {
			return nil, ErrCapacity
		}
	}
	entryCopy := proto.Clone(relay).(*controlv1.RelayEntry)
	s := newRelaySession(c, relayID, entryCopy)
	c.sessions[relayID] = s
	view := maps.Clone(c.sessions)
	c.sessionView.Store(&view)
	s.start()
	return s, nil
}

func (c *Client) enqueueInbound(pkt RelayPacket) {
	select {
	case c.packets <- pkt:
	default:
		// Non-blocking drop-newest (OD-P205-05, AB-05).
		c.droppedInbound.Add(1)
	}
}

func sameRelayEntry(a, b *controlv1.RelayEntry) bool {
	return a.RelayId == b.RelayId &&
		a.Hostname == b.Hostname &&
		a.TlsServerName == b.TlsServerName &&
		a.TcpPort == b.TcpPort &&
		slices.Equal(a.Addresses, b.Addresses)
}

func parseCanonicalUUIDBytes(id string) ([RelayIDSize]byte, error) {
	if err := controlproto.ValidateCanonicalUUID(id); err != nil {
		return [RelayIDSize]byte{}, err
	}
	var raw [32]byte
	j := 0
	for i := 0; i < len(id); i++ {
		if id[i] == '-' {
			continue
		}
		raw[j] = id[i]
		j++
	}
	var out [RelayIDSize]byte
	if _, err := hex.Decode(out[:], raw[:]); err != nil {
		return [RelayIDSize]byte{}, ErrInvalidRelayEntry
	}
	return out, nil
}

func cryptoRandDuration(maxDur time.Duration) time.Duration {
	if maxDur <= 0 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(maxDur)+1))
	if err != nil {
		return maxDur
	}
	return time.Duration(n.Int64())
}

func timerWait(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func nextBackoffCap(attempt int) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	shift := attempt
	if shift > 6 {
		shift = 6
	}
	capDur := controlproto.ReconnectBackoffInitial << shift
	if capDur > controlproto.ReconnectBackoffMax {
		capDur = controlproto.ReconnectBackoffMax
	}
	return capDur
}
