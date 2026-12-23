// Package path decides which transport WireGuard packets of each peer use. It
// is the only caller of wg.MuxBind.SetPeerPath (P2-06 SC-P206-7). A peer without
// a secure path has none: its packets fail and are never queued (AB-10).
package path

import (
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zed378/zedhub/internal/agent/relayclient"
	"github.com/zed378/zedhub/internal/agent/relayselect"
	"github.com/zed378/zedhub/internal/agent/wg"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/diag"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

const (
	// oldHomeGrace keeps the previous home relay connected after the new one is
	// announced, because peers send to the old one until their netmap arrives
	// (initial value: the controller collects for 1 s, plus delivery).
	oldHomeGrace = 10 * time.Second

	backoffInitial = time.Second      // ADR-046
	backoffMax     = 60 * time.Second // ADR-046
)

var (
	// ErrInvalidConfig reports a missing dependency.
	ErrInvalidConfig = errors.New("path: invalid config")
	// ErrAlreadyRunning reports a second concurrent Run.
	ErrAlreadyRunning = errors.New("path: already running")
	errNoRelay        = errors.New("path: no relay client")
)

type (
	relayKey = [wg.RelayIDSize]byte
	peerKey  = [wg.KeySize]byte
)

// Bind is the part of wg.MuxBind that carries path choices.
type Bind interface {
	SetPeerPath(peer [wg.KeySize]byte, choice wg.PathChoice) error
	SetRelaySender(fn wg.RelaySender)
	EnqueueRelayPacket(relay [wg.RelayIDSize]byte, peer [wg.KeySize]byte, packet []byte)
}

// Relay is the part of relayclient.Client that carries packets and pairs.
type Relay interface {
	EnsurePair(ctx context.Context, relay *controlv1.RelayEntry, peer [relayclient.PeerKeySize]byte, peerNodeID string) error
	ClosePair(relay [relayclient.RelayIDSize]byte, peer [relayclient.PeerKeySize]byte)
	PairAdmitted(relay [relayclient.RelayIDSize]byte, peer [relayclient.PeerKeySize]byte) bool
	ConnectionState(relay [relayclient.RelayIDSize]byte) relayclient.ConnState
	SendPacket(relay [relayclient.RelayIDSize]byte, peer [relayclient.PeerKeySize]byte, packet []byte) error
	Packets() <-chan relayclient.RelayPacket
	Changes() <-chan struct{}
	Close()
}

// Config configures a Manager. The callbacks run without a lock held and must
// not block.
type Config struct {
	// NewRelay creates the relay client of one Run. authorized answers from the
	// installed view and never blocks.
	NewRelay func(authorized func(peer [wg.KeySize]byte) bool) (Relay, error)
	// Bind returns the bind of the current device, or nil without a device.
	Bind func() Bind
	// Supported reports whether the data plane can switch paths. The kernel
	// backend cannot, so all its peers keep the Phase 1 configuration.
	Supported func() bool
	// OnHomeState reports the connection to the selected home relay.
	OnHomeState func(relayselect.HomeConnState)
	// OnAnnounce reports that AnnouncedHome has a new value.
	OnAnnounce func()
	// OnRelayPath reports that the first relay path came up or the last went down.
	OnRelayPath func(up bool)
	// Jitter returns a delay in [0, limit]. Defaults to full jitter (ADR-046).
	Jitter func(limit time.Duration) time.Duration
}

func (Config) String() string             { return diag.Redacted }
func (Config) GoString() string           { return diag.Redacted }
func (Config) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (Config) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

type peer struct {
	nodeID   string
	key      peerKey
	relay    string // home relay of the peer; empty when not path-managed
	endpoint netip.AddrPort
}

// Manager keeps the path of every path-managed peer and the relay pairs behind
// them. View calls (Prepare, Installed, Clear) must be serialized by the caller,
// as the netmap receiver does.
type Manager struct {
	cfg        Config
	wake       chan struct{} // capacity 1
	running    atomic.Bool
	authorized atomic.Pointer[map[peerKey]struct{}]
	sender     atomic.Pointer[relayBox]
	// noTokens is set while the controller gives no relay tokens. A home relay
	// that is down then says nothing about the relay, and no other relay would
	// work better, so the selector must not fail over.
	noTokens atomic.Bool
	retryNow atomic.Bool

	mu     sync.Mutex
	known  map[string]string // last home relay per visible peer (SC-P206-2)
	peers  []peer            // sorted by node ID
	relays map[string]*controlv1.RelayEntry

	home, announced, oldHome string
	oldHomeUntil             time.Time
	homeState                relayselect.HomeConnState
	relayPathUp              bool
}

type relayBox struct{ Relay }

// New validates cfg and constructs a Manager without starting anything.
func New(cfg Config) (*Manager, error) {
	if cfg.NewRelay == nil || cfg.Bind == nil || cfg.Supported == nil {
		return nil, ErrInvalidConfig
	}
	if cfg.OnHomeState == nil {
		cfg.OnHomeState = func(relayselect.HomeConnState) {}
	}
	if cfg.OnAnnounce == nil {
		cfg.OnAnnounce = func() {}
	}
	if cfg.OnRelayPath == nil {
		cfg.OnRelayPath = func(bool) {}
	}
	if cfg.Jitter == nil {
		cfg.Jitter = func(limit time.Duration) time.Duration {
			return time.Duration(rand.Int64N(int64(limit) + 1)) // #nosec G404 -- spreads retries, not a secret
		}
	}
	return &Manager{cfg: cfg, wake: make(chan struct{}, 1), known: make(map[string]string)}, nil
}

func (*Manager) String() string             { return diag.Redacted }
func (*Manager) GoString() string           { return diag.Redacted }
func (*Manager) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (*Manager) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

// Prepare runs before a view is installed. Peers that the view no longer
// contains lose their path at once. The result names the path-managed peers of
// the view (SC-P206-1).
func (m *Manager) Prepare(view *controlv1.NetmapSnapshot, minor uint32) map[string]bool {
	visible := make(map[peerKey]bool, len(view.GetPeers()))
	for _, p := range view.GetPeers() {
		if k, ok := keyOf(p); ok {
			visible[k] = true
		}
	}
	m.mu.Lock()
	plan := m.planLocked(view, minor)
	var gone []peer
	m.peers = slices.DeleteFunc(m.peers, func(p peer) bool {
		if visible[p.key] {
			return false
		}
		gone = append(gone, p)
		return true
	})
	m.storeAuthorizedLocked()
	m.blockLocked(gone)
	m.mu.Unlock()
	m.signal()

	managed := make(map[string]bool, len(plan))
	for id := range plan {
		managed[id] = true
	}
	return managed
}

// Installed runs after the data plane accepted a view and sets the paths on the
// current device, which may be a new one.
func (m *Manager) Installed(view *controlv1.NetmapSnapshot, minor uint32) {
	m.mu.Lock()
	m.known = m.planLocked(view, minor)
	m.relays = relaysOf(view, minor)
	m.peers = m.peers[:0]
	for _, p := range view.GetPeers() {
		k, ok := keyOf(p)
		if !ok {
			continue
		}
		next := peer{nodeID: p.GetNodeId(), key: k, relay: m.known[p.GetNodeId()]}
		if eps := p.GetEndpoints(); len(eps) == 1 {
			next.endpoint, _ = netip.ParseAddrPort(eps[0])
		}
		m.peers = append(m.peers, next)
	}
	slices.SortFunc(m.peers, func(a, b peer) int { return cmp.Compare(a.nodeID, b.nodeID) })
	m.storeAuthorizedLocked()
	done := m.refreshLocked(time.Now())
	m.mu.Unlock()
	done()
	m.signal()
}

// Clear removes every path. It runs when the lease ends or a view is refused.
func (m *Manager) Clear() {
	m.mu.Lock()
	m.blockLocked(m.peers)
	m.peers = nil
	m.relays = nil
	m.storeAuthorizedLocked()
	done := m.refreshLocked(time.Now())
	m.mu.Unlock()
	done()
	m.signal()
}

// SetHome sets the home relay that the agent selected; empty means none.
func (m *Manager) SetHome(relayID string) {
	m.mu.Lock()
	if m.home != relayID {
		m.home = relayID
		m.homeState = relayselect.HomeConnState{}
	}
	done := m.refreshLocked(time.Now())
	m.mu.Unlock()
	done()
	m.signal()
}

// ControllerReady ends the current back-off of all pairs, because relay tokens
// are available again.
func (m *Manager) ControllerReady() {
	m.retryNow.Store(true)
	m.signal()
}

// AnnouncedHome is the home relay that peers should learn. It follows the
// selected one once that is connected, so that peers never send to a relay
// where this node is not present yet.
func (m *Manager) AnnouncedHome() (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.announced, m.announced != ""
}

// planLocked maps path-managed peers to their home relay. An empty or unknown
// relay keeps the last value while that relay is in the map (SC-P206-2).
func (m *Manager) planLocked(view *controlv1.NetmapSnapshot, minor uint32) map[string]string {
	plan := make(map[string]string, len(view.GetPeers()))
	relays := relaysOf(view, minor)
	if len(relays) == 0 || !m.cfg.Supported() {
		return plan
	}
	for _, p := range view.GetPeers() {
		id := p.GetNodeId()
		for _, relay := range []string{p.GetHomeRelayId(), m.known[id]} {
			if _, ok := relays[relay]; ok {
				plan[id] = relay
				break
			}
		}
	}
	return plan
}

func (m *Manager) storeAuthorizedLocked() {
	set := make(map[peerKey]struct{}, len(m.peers))
	for _, p := range m.peers {
		set[p.key] = struct{}{}
	}
	m.authorized.Store(&set)
}

func (m *Manager) isAuthorized(k peerKey) bool {
	set := m.authorized.Load()
	if set == nil {
		return false
	}
	_, ok := (*set)[k]
	return ok
}

func (m *Manager) blockLocked(peers []peer) {
	bind := m.cfg.Bind()
	if bind == nil {
		return
	}
	for _, p := range peers {
		if p.relay != "" {
			// An unregistered peer has no path either.
			_ = bind.SetPeerPath(p.key, wg.PathChoice{Kind: wg.PathNone})
		}
	}
}

// refreshLocked sets all paths, the announced home relay and the home state from
// the current relay state. The returned function reports what changed.
func (m *Manager) refreshLocked(now time.Time) func() {
	box := m.sender.Load()
	relayUp := false
	if bind := m.cfg.Bind(); bind != nil {
		bind.SetRelaySender(m.send)
		for _, p := range m.peers {
			if p.relay == "" {
				continue
			}
			choice := wg.PathChoice{Kind: wg.PathNone}
			id, ok := parseRelayID(p.relay)
			switch {
			case ok && box != nil && box.PairAdmitted(id, p.key):
				choice = wg.PathChoice{Kind: wg.PathRelay, RelayID: id}
				relayUp = true
			case p.endpoint.IsValid():
				choice = wg.PathChoice{Kind: wg.PathDirect, Direct: p.endpoint}
			}
			if bind.SetPeerPath(p.key, choice) != nil && choice.Kind != wg.PathNone {
				_ = bind.SetPeerPath(p.key, wg.PathChoice{Kind: wg.PathNone})
			}
		}
	}

	homeUp := box != nil && m.connectedLocked(box, m.home)
	announced := m.announceLocked(homeUp, now)
	state := m.homeStateLocked(box, homeUp, now)
	stateChanged := state != m.homeState
	m.homeState = state
	pathChanged := relayUp != m.relayPathUp
	m.relayPathUp = relayUp
	return func() {
		if announced {
			m.cfg.OnAnnounce()
			m.signal()
		}
		if stateChanged {
			m.cfg.OnHomeState(state)
		}
		if pathChanged {
			m.cfg.OnRelayPath(relayUp)
		}
	}
}

func (m *Manager) connectedLocked(box *relayBox, relay string) bool {
	id, ok := parseRelayID(relay)
	return ok && box.ConnectionState(id) == relayclient.StateConnected
}

func (m *Manager) announceLocked(homeUp bool, now time.Time) bool {
	if m.home == m.announced {
		return false
	}
	_, oldUsable := m.relays[m.announced]
	// With no peer there is no pair and thus no connection to wait for.
	if m.home != "" && !homeUp && len(m.peers) > 0 && oldUsable {
		return false
	}
	m.oldHome, m.oldHomeUntil = m.announced, now.Add(oldHomeGrace)
	m.announced = m.home
	return true
}

func (m *Manager) homeStateLocked(box *relayBox, homeUp bool, now time.Time) relayselect.HomeConnState {
	_, inMap := m.relays[m.home]
	switch {
	case box == nil || !inMap || len(m.peers) == 0:
		return relayselect.HomeConnState{State: relayselect.HomeStateUnknown}
	case homeUp:
		return relayselect.HomeConnState{State: relayselect.HomeStateUp}
	case m.noTokens.Load():
		return relayselect.HomeConnState{State: relayselect.HomeStateUnknown}
	case m.homeState.State == relayselect.HomeStateDown:
		return m.homeState
	}
	return relayselect.HomeConnState{State: relayselect.HomeStateDown, DownSince: now}
}

func (m *Manager) send(relay [wg.RelayIDSize]byte, k [wg.KeySize]byte, packet []byte) error {
	box := m.sender.Load()
	if box == nil {
		return errNoRelay
	}
	return box.SendPacket(relay, k, packet)
}

func (m *Manager) signal() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

func relaysOf(view *controlv1.NetmapSnapshot, minor uint32) map[string]*controlv1.RelayEntry {
	relays := make(map[string]*controlv1.RelayEntry)
	if minor < 1 {
		return relays
	}
	for _, r := range view.GetRelayMap().GetRelays() {
		if _, ok := parseRelayID(r.GetRelayId()); ok {
			relays[r.GetRelayId()] = proto.Clone(r).(*controlv1.RelayEntry)
		}
	}
	return relays
}

func keyOf(p *controlv1.PeerView) (peerKey, bool) {
	raw := p.GetNodePublicKey()
	if len(raw) != wg.KeySize || bytes.Equal(raw, make([]byte, wg.KeySize)) {
		return peerKey{}, false
	}
	return peerKey(raw), true
}

func parseRelayID(id string) (relayKey, bool) {
	var out relayKey
	if controlproto.ValidateCanonicalUUID(id) != nil {
		return out, false
	}
	n, err := hex.Decode(out[:], []byte(strings.ReplaceAll(id, "-", "")))
	return out, err == nil && n == len(out)
}
