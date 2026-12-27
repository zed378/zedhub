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
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zed378/zedhub/internal/agent/prober"
	"github.com/zed378/zedhub/internal/agent/relayclient"
	"github.com/zed378/zedhub/internal/agent/relayselect"
	"github.com/zed378/zedhub/internal/agent/wg"
	"github.com/zed378/zedhub/internal/candidateaddr"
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
	NetworkChanged(affected func(local, remote net.Addr) bool)
	Close()
}

// Direct is the part of prober.Prober that finds and checks direct paths.
type Direct interface {
	ConfirmedPaths(peerNodeID string) []prober.ConfirmedPath
	Changes() <-chan struct{}
	RefreshPeer(peerNodeID string)
	CheckPath(peerNodeID string, remote netip.AddrPort)
}

// Event names a change of the selected paths in the log. It never says which
// peer changed (AB-21).
type Event string

const (
	EventUpgraded       Event = "upgraded"
	EventSwitched       Event = "switched"
	EventFallback       Event = "fallback"
	EventDirectRejected Event = "direct_rejected"
)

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
	// Direct supplies the confirmed direct paths. Without it only relays are used.
	Direct Direct
	// Overlay returns the prefixes that no direct path may use (AB-07).
	Overlay func() []netip.Prefix
	// Traffic reads the WireGuard counters. Without it a dead direct path is
	// noticed only by the keepalive of the prober.
	Traffic func(ctx context.Context) (map[[wg.KeySize]byte]wg.PeerTraffic, error)
	// OnSelect reports a change between relay and direct paths.
	OnSelect func(Event)
	// OnHomeState reports the connection to the selected home relay.
	OnHomeState func(relayselect.HomeConnState)
	// OnAnnounce reports that AnnouncedHome has a new value.
	OnAnnounce func()
	// OnRelayPath reports that the first relay pair of a peer came up or the last
	// went down. Pairs stay up while their peers use direct paths (ADR-185).
	OnRelayPath func(up bool)
	// Jitter returns a delay in [0, limit]. Defaults to full jitter (ADR-046).
	Jitter func(limit time.Duration) time.Duration
}

func (Config) String() string             { return diag.Redacted }
func (Config) GoString() string           { return diag.Redacted }
func (Config) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (Config) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

type peer struct {
	nodeID string
	key    peerKey
	relay  string // home relay of the peer; empty when not path-managed
}

// Manager keeps the path of every path-managed peer and the relay pairs behind
// them. View calls (Prepare, Installed, Clear) must be serialized by the caller,
// as the netmap receiver does.
type Manager struct {
	cfg     Config
	wake    chan struct{} // capacity 1
	running atomic.Bool
	// The values are set when the peer sends through a relay.
	authorized atomic.Pointer[map[peerKey]*atomic.Bool]
	sender     atomic.Pointer[relayBox]
	// noTokens is set while the controller gives no relay tokens. A home relay
	// that is down then says nothing about the relay, and no other relay would
	// work better, so the selector must not fail over.
	noTokens atomic.Bool
	retryNow atomic.Bool

	// reportMu is held during a state report, and mu is taken inside it.
	reportMu sync.Mutex

	mu     sync.Mutex
	known  map[string]string // last home relay per visible peer (SC-P206-2)
	peers  []peer            // sorted by node ID
	relays map[string]*controlv1.RelayEntry

	home, announced, oldHome string
	oldHomeUntil             time.Time
	homeState                relayselect.HomeConnState
	relayPathUp              bool
	reportedHome             relayselect.HomeConnState
	reportedPathUp           bool

	selectors map[peerKey]*selector // path-managed peers only
	selecting bool                  // a peer has or tries a direct path
	onDirect  bool
	rejected  bool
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
	if cfg.OnSelect == nil {
		cfg.OnSelect = func(Event) {}
	}
	if cfg.Overlay == nil {
		cfg.Overlay = func() []netip.Prefix { return nil }
	}
	if cfg.Jitter == nil {
		cfg.Jitter = func(limit time.Duration) time.Duration {
			return time.Duration(rand.Int64N(int64(limit) + 1)) // #nosec G404 -- spreads retries, not a secret
		}
	}
	return &Manager{cfg: cfg, wake: make(chan struct{}, 1), known: make(map[string]string), selectors: make(map[peerKey]*selector)}, nil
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
		delete(m.selectors, p.key)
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
		m.peers = append(m.peers, peer{nodeID: p.GetNodeId(), key: k, relay: m.known[p.GetNodeId()]})
	}
	m.syncSelectorsLocked()
	slices.SortFunc(m.peers, func(a, b peer) int { return cmp.Compare(a.nodeID, b.nodeID) })
	m.storeAuthorizedLocked()
	done := m.refreshLocked(time.Now(), nil)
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
	clear(m.selectors)
	m.storeAuthorizedLocked()
	done := m.refreshLocked(time.Now(), nil)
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
		m.reportedHome = relayselect.HomeConnState{}
	}
	done := m.refreshLocked(time.Now(), nil)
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

// NetworkChanged ends all waiting times after this host moved to another network
// and closes the relay connections that affected names (ADR-189).
func (m *Manager) NetworkChanged(affected func(local, remote net.Addr) bool) {
	now := time.Now()
	m.mu.Lock()
	for _, s := range m.selectors {
		s.networkChanged(now)
	}
	m.mu.Unlock()
	if box := m.sender.Load(); box != nil {
		box.NetworkChanged(affected)
	}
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

// HomeConnected reports whether the connection to the selected home relay works.
func (m *Manager) HomeConnected() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.homeState.State == relayselect.HomeStateUp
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
	set := make(map[peerKey]*atomic.Bool, len(m.peers))
	for _, p := range m.peers {
		set[p.key] = new(atomic.Bool)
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

// relayed returns the relay mark of an authorized peer, or nil.
func (m *Manager) relayed(k peerKey) *atomic.Bool {
	if set := m.authorized.Load(); set != nil {
		return (*set)[k]
	}
	return nil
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

// syncSelectorsLocked keeps one selector per path-managed peer.
func (m *Manager) syncSelectorsLocked() {
	keep := make(map[peerKey]*selector, len(m.peers))
	for _, p := range m.peers {
		if p.relay == "" {
			continue
		}
		if keep[p.key] = m.selectors[p.key]; keep[p.key] == nil {
			keep[p.key] = &selector{}
		}
	}
	m.selectors = keep
}

// directLocked advances the selector of p and returns its direct path, if any.
func (m *Manager) directLocked(now time.Time, p peer, overlay []netip.Prefix, counters map[peerKey]wg.PeerTraffic, after *[]func()) (netip.AddrPort, bool) {
	s := m.selectors[p.key]
	if m.cfg.Direct == nil || s == nil {
		return netip.AddrPort{}, false
	}
	// The prober has checked these addresses. This is the last place before
	// ciphertext leaves, so they are checked again (AB-07, ADR-185).
	all := m.cfg.Direct.ConfirmedPaths(p.nodeID)
	usable := make([]prober.ConfirmedPath, 0, len(all))
	for _, c := range all {
		if candidateaddr.Check(c.Remote, overlay...) == nil {
			usable = append(usable, c)
		}
	}
	rejected := len(usable) != len(all)
	var seen *traffic
	if c, ok := counters[p.key]; ok {
		seen = &traffic{received: c.Received, sent: c.Sent}
	}
	mark := m.relayed(p.key)
	d := s.step(now, usable, seen, mark != nil && mark.Load())
	if d.relayedSeen && mark != nil {
		mark.Store(false)
	}
	if d.check.IsValid() {
		*after = append(*after, func() { m.cfg.Direct.CheckPath(p.nodeID, d.check) })
	}
	if d.refresh {
		*after = append(*after, func() { m.cfg.Direct.RefreshPeer(p.nodeID) })
	}
	if event := eventOf(d.event); event != "" {
		*after = append(*after, func() { m.cfg.OnSelect(event) })
	}
	m.selecting = m.selecting || len(usable) > 0
	m.onDirect = m.onDirect || d.direct.IsValid()
	return d.direct, rejected
}

func eventOf(e selectEvent) Event {
	switch e {
	case selectUpgraded:
		return EventUpgraded
	case selectSwitched:
		return EventSwitched
	case selectFallback:
		return EventFallback
	}
	return ""
}

// refreshLocked sets all paths, the announced home relay and the home state from
// the current relay state and the confirmed direct paths. The returned function
// reports what changed.
func (m *Manager) refreshLocked(now time.Time, counters map[peerKey]wg.PeerTraffic) func() {
	box := m.sender.Load()
	relayUp, rejected := false, false
	var after []func()
	m.selecting, m.onDirect = false, false
	if box == nil {
		// Not running: nobody would notice that a direct path died.
		clear(m.selectors)
		m.syncSelectorsLocked()
	}
	if bind := m.cfg.Bind(); bind != nil {
		bind.SetRelaySender(m.send)
		overlay := m.cfg.Overlay()
		for _, p := range m.peers {
			if p.relay == "" {
				continue
			}
			var direct netip.AddrPort
			if box != nil {
				var bad bool
				direct, bad = m.directLocked(now, p, overlay, counters, &after)
				rejected = rejected || bad
			}
			choice := wg.PathChoice{Kind: wg.PathNone}
			id, ok := parseRelayID(p.relay)
			if ok && box != nil && box.PairAdmitted(id, p.key) {
				choice = wg.PathChoice{Kind: wg.PathRelay, RelayID: id}
				relayUp = true
			}
			if direct.IsValid() {
				choice = wg.PathChoice{Kind: wg.PathDirect, Direct: direct}
			}
			if bind.SetPeerPath(p.key, choice) != nil && choice.Kind != wg.PathNone {
				_ = bind.SetPeerPath(p.key, wg.PathChoice{Kind: wg.PathNone})
			}
		}
	}

	homeUp := box != nil && m.connectedLocked(box, m.home)
	announced := m.announceLocked(homeUp, now)
	m.homeState = m.homeStateLocked(box, homeUp, now)
	m.relayPathUp = relayUp
	if rejected && !m.rejected {
		after = append(after, func() { m.cfg.OnSelect(EventDirectRejected) })
	}
	m.rejected = rejected
	return func() {
		for _, f := range after {
			f()
		}
		if announced {
			m.cfg.OnAnnounce()
			m.signal()
		}
		m.reportStates()
	}
}

// reportStates reports the current states, not those of the refresh that calls
// it. Refreshes overlap, and an old state that arrives last would make the
// selector replace a connected relay.
func (m *Manager) reportStates() {
	m.reportMu.Lock()
	defer m.reportMu.Unlock()
	m.mu.Lock()
	home, pathUp := m.homeState, m.relayPathUp
	homeChanged, pathChanged := home != m.reportedHome, pathUp != m.reportedPathUp
	m.reportedHome, m.reportedPathUp = home, pathUp
	m.mu.Unlock()
	if homeChanged {
		m.cfg.OnHomeState(home)
	}
	if pathChanged {
		m.cfg.OnRelayPath(pathUp)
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
