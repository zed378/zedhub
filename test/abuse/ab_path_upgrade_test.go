package abuse

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zed378/zedhub/internal/agent/disco"
	"github.com/zed378/zedhub/internal/agent/path"
	"github.com/zed378/zedhub/internal/agent/prober"
	"github.com/zed378/zedhub/internal/agent/relayclient"
	"github.com/zed378/zedhub/internal/agent/wg"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"golang.zx2c4.com/wireguard/conn"
)

const (
	upgradeRelay = "0197f000-0000-7000-8000-00000000000a"
	upgradePeer  = "0197f000-0000-7000-9000-000000000001"
	upgradeAddr  = "198.18.4.2:51820"
	upgradeOther = "198.18.66.6:51820"
)

// upgradeInner records where WireGuard packets leave.
type upgradeInner struct {
	conn.Bind
	mu   sync.Mutex
	sent []string
}

func (b *upgradeInner) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	return []conn.ReceiveFunc{func([][]byte, []int, []conn.Endpoint) (int, error) { return 0, errors.New("closed") }}, 51820, nil
}
func (b *upgradeInner) Close() error { return nil }
func (b *upgradeInner) Send(_ [][]byte, ep conn.Endpoint) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sent = append(b.sent, ep.DstToString())
	return nil
}

func (b *upgradeInner) take() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := b.sent
	b.sent = nil
	return out
}

// upgradeDisco answers probes of the addresses in alive.
type upgradeDisco struct {
	mu        sync.Mutex
	alive     map[netip.AddrPort]bool
	probed    map[netip.AddrPort]int
	confirmed chan disco.PathConfirmation
}

func (d *upgradeDisco) SendPing(_ context.Context, peer string, dst netip.AddrPort) error {
	d.mu.Lock()
	d.probed[dst]++
	alive := d.alive[dst]
	d.mu.Unlock()
	if alive {
		time.AfterFunc(10*time.Millisecond, func() { d.confirm(peer, dst) })
	}
	return nil
}

func (d *upgradeDisco) confirm(peer string, remote netip.AddrPort) {
	d.confirmed <- disco.PathConfirmation{PeerNodeID: peer, Remote: remote, RTT: 10 * time.Millisecond, ConfirmedAt: time.Now()}
}
func (d *upgradeDisco) setAlive(addr string, alive bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.alive[netip.MustParseAddrPort(addr)] = alive
}
func (d *upgradeDisco) Confirmations() <-chan disco.PathConfirmation     { return d.confirmed }
func (d *upgradeDisco) RequestCallMeMaybe(context.Context, string) error { return nil }
func (d *upgradeDisco) Hints() <-chan disco.CallMeMaybeHint              { return nil }
func (d *upgradeDisco) PingSources() <-chan disco.PingSource             { return nil }
func (d *upgradeDisco) CancelPeer(string)                                {}

type upgradeRelayClient struct {
	mu      sync.Mutex
	up      bool
	sent    int
	changes chan struct{}
	packets chan relayclient.RelayPacket
}

func (r *upgradeRelayClient) EnsurePair(context.Context, *controlv1.RelayEntry, [relayclient.PeerKeySize]byte, string) error {
	if !r.isUp() {
		return errors.New("relay down")
	}
	return nil
}
func (r *upgradeRelayClient) isUp() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.up
}
func (r *upgradeRelayClient) setUp(up bool) {
	r.mu.Lock()
	r.up = up
	r.mu.Unlock()
	select {
	case r.changes <- struct{}{}:
	default:
	}
}
func (r *upgradeRelayClient) ClosePair([relayclient.RelayIDSize]byte, [relayclient.PeerKeySize]byte) {
}
func (r *upgradeRelayClient) PairAdmitted([relayclient.RelayIDSize]byte, [relayclient.PeerKeySize]byte) bool {
	return r.isUp()
}
func (r *upgradeRelayClient) ConnectionState([relayclient.RelayIDSize]byte) relayclient.ConnState {
	var none relayclient.ConnState
	if r.isUp() {
		return relayclient.StateConnected
	}
	return none
}
func (r *upgradeRelayClient) SendPacket([relayclient.RelayIDSize]byte, [relayclient.PeerKeySize]byte, []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sent++
	return nil
}
func (r *upgradeRelayClient) take() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := r.sent
	r.sent = 0
	return n
}
func (r *upgradeRelayClient) Packets() <-chan relayclient.RelayPacket          { return r.packets }
func (r *upgradeRelayClient) Changes() <-chan struct{}                         { return r.changes }
func (r *upgradeRelayClient) NetworkChanged(func(local, remote net.Addr) bool) {}
func (r *upgradeRelayClient) Close()                                           {}

// lyingDirect is a source of confirmed paths that skips every address check.
type lyingDirect struct {
	path.Direct
	remote netip.AddrPort
}

func (l lyingDirect) ConfirmedPaths(id string) []prober.ConfirmedPath {
	return []prober.ConfirmedPath{{PeerNodeID: id, Remote: l.remote, RTT: time.Millisecond, ConfirmedAt: time.Now()}}
}

// upgradeStack is the real prober, path manager and bind of one agent.
type upgradeStack struct {
	t      *testing.T
	disco  *upgradeDisco
	relay  *upgradeRelayClient
	inner  *upgradeInner
	mux    *wg.MuxBind
	ep     conn.Endpoint
	prober *prober.Prober
	paths  *path.Manager
}

var upgradeOverlay = []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("fd12:3456:789a::/48")}

func startUpgradeStack(t *testing.T, candidates []string, wrap func(path.Direct) path.Direct) *upgradeStack {
	t.Helper()
	s := &upgradeStack{
		t:     t,
		disco: &upgradeDisco{alive: make(map[netip.AddrPort]bool), probed: make(map[netip.AddrPort]int), confirmed: make(chan disco.PathConfirmation, 64)},
		relay: &upgradeRelayClient{up: true, changes: make(chan struct{}, 1), packets: make(chan relayclient.RelayPacket)},
		inner: &upgradeInner{Bind: conn.NewDefaultBind()}, // parses endpoints only
	}
	s.mux = wg.NewMuxBind(s.inner)
	key := [wg.KeySize]byte(slices.Repeat([]byte{7}, wg.KeySize))
	synthetic, err := s.mux.RegisterPeerPath(key)
	if err != nil {
		t.Fatal(err)
	}
	if s.ep, err = s.mux.ParseEndpoint(synthetic.String()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.mux.Open(0); err != nil {
		t.Fatal(err)
	}
	if s.prober, err = prober.New(s.disco); err != nil {
		t.Fatal(err)
	}
	var direct path.Direct = s.prober
	if wrap != nil {
		direct = wrap(direct)
	}
	manager, err := path.New(path.Config{
		NewRelay:  func(func([wg.KeySize]byte) bool) (path.Relay, error) { return s.relay, nil },
		Bind:      func() path.Bind { return s.mux },
		Supported: func() bool { return true },
		Direct:    direct,
		Overlay:   func() []netip.Prefix { return upgradeOverlay },
	})
	if err != nil {
		t.Fatal(err)
	}
	s.paths = manager
	ctx, cancel := context.WithCancel(t.Context())
	var running sync.WaitGroup
	running.Go(func() { _ = s.prober.Run(ctx) })
	running.Go(func() { _ = manager.Run(ctx) })
	t.Cleanup(func() {
		cancel()
		running.Wait()
		_ = s.mux.Close()
	})
	view := &controlv1.NetmapSnapshot{
		Self:     &controlv1.SelfNode{Addresses: []string{"100.64.0.1/32"}},
		RelayMap: &controlv1.RelayMap{Relays: []*controlv1.RelayEntry{{RelayId: upgradeRelay}}},
		Peers: []*controlv1.PeerView{{
			NodeId: upgradePeer, NodePublicKey: key[:], HomeRelayId: upgradeRelay,
			AllowedIps: []string{"100.64.0.2/32"}, Candidates: candidates,
		}},
	}
	manager.Prepare(view, 1)
	manager.Installed(view, 1)
	s.prober.SetPeers([]prober.PeerInput{{NodeID: upgradePeer, HasDiscoKey: true, Candidates: candidates}}, upgradeOverlay)
	return s
}

// expect sends one WireGuard packet after d and checks where it left.
func (s *upgradeStack) expect(d time.Duration, relayed int, direct ...string) {
	s.t.Helper()
	time.Sleep(d)
	synctest.Wait()
	s.inner.take()
	s.relay.take()
	packet := make([]byte, 64)
	packet[0] = 4
	err := s.mux.Send([][]byte{packet}, s.ep)
	if got := s.inner.take(); !slices.Equal(got, direct) {
		s.t.Fatalf("%d packets left over UDP or to a wrong address, want %d", len(got), len(direct))
	}
	if got := s.relay.take(); got != relayed {
		s.t.Fatalf("%d packets left over the relay, want %d", got, relayed)
	}
	if none := relayed == 0 && len(direct) == 0; none != (err != nil) {
		s.t.Fatalf("send error present = %t, want %t", err != nil, none)
	}
}

// AB-06: a confirmation for an address that the controller never sent, or for
// another peer, does not move the path.
func TestAB06_PathSelect_ForgedConfirmationCannotRoam(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := startUpgradeStack(t, []string{upgradeAddr}, nil)
		s.disco.setAlive(upgradeAddr, true)
		s.expect(time.Second, 1)
		s.expect(10*time.Second, 0, upgradeAddr)
		for range 20 {
			s.disco.confirm(upgradePeer, netip.MustParseAddrPort(upgradeOther))
			s.disco.confirm("0197f000-0000-7000-9000-0000000000ee", netip.MustParseAddrPort(upgradeAddr))
			s.expect(time.Second, 0, upgradeAddr)
		}
	})
}

// AB-07: forbidden candidates get no probe and no traffic, even when the source
// of confirmed paths fails to filter them.
func TestAB07_PathSelect_InjectedCandidateNeverUsed(t *testing.T) {
	bad := []string{"127.0.0.1:51820", "100.64.0.9:51820", "[fd12:3456:789a::9]:51820", "[100::1]:1", "224.0.0.1:51820", "169.254.1.1:51820"}
	synctest.Test(t, func(t *testing.T) {
		s := startUpgradeStack(t, bad, nil)
		for _, addr := range bad {
			s.disco.setAlive(addr, true)
		}
		s.expect(time.Minute, 1)
		if len(s.disco.probed) != 0 {
			t.Fatalf("%d forbidden addresses were probed", len(s.disco.probed))
		}
	})
	for _, addr := range bad {
		synctest.Test(t, func(t *testing.T) {
			s := startUpgradeStack(t, nil, func(d path.Direct) path.Direct { return lyingDirect{d, netip.MustParseAddrPort(addr)} })
			s.expect(20*time.Second, 1)
		})
	}
}

// AB-10: without an answered probe and without the relay, nothing is sent.
func TestAB10_PathSelect_NoFallbackWithoutAPath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := startUpgradeStack(t, []string{upgradeAddr}, nil)
		s.relay.setUp(false)
		s.expect(20*time.Second, 0)
		s.disco.setAlive(upgradeAddr, true)
		s.expect(time.Minute, 0, upgradeAddr)
		// The direct path dies while the relay is still down.
		s.disco.setAlive(upgradeAddr, false)
		s.expect(prober.ConfirmedStaleTimeout+5*time.Second, 0)
		s.relay.setUp(true)
		s.expect(time.Minute, 1)
	})
}
