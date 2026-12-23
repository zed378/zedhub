package path

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zed378/zedhub/internal/agent/prober"
	"github.com/zed378/zedhub/internal/agent/relayclient"
	"github.com/zed378/zedhub/internal/agent/relayselect"
	"github.com/zed378/zedhub/internal/agent/wg"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

const (
	relayA = "0197f000-0000-7000-8000-00000000000a"
	relayB = "0197f000-0000-7000-8000-00000000000b"
	admin  = "198.18.9.9:51820"
)

func rid(t *testing.T, id string) relayKey {
	t.Helper()
	k, ok := parseRelayID(id)
	if !ok {
		t.Fatalf("bad relay ID %q", id)
	}
	return k
}

func pkey(i int) peerKey { return peerKey{31: byte(i)} }

func nodeID(i int) string { return fmt.Sprintf("0197f000-0000-7000-9000-%012x", i) }

func peerView(i int, home string, endpoints ...string) *controlv1.PeerView {
	k := pkey(i)
	return &controlv1.PeerView{NodeId: nodeID(i), NodePublicKey: k[:], HomeRelayId: home, Endpoints: endpoints}
}

func viewOf(relays []string, peers ...*controlv1.PeerView) *controlv1.NetmapSnapshot {
	m := &controlv1.RelayMap{}
	for _, id := range relays {
		m.Relays = append(m.Relays, &controlv1.RelayEntry{RelayId: id})
	}
	return &controlv1.NetmapSnapshot{RelayMap: m, Peers: peers}
}

type fakeBind struct {
	mu    sync.Mutex
	paths map[peerKey]wg.PathChoice
	send  wg.RelaySender
	recv  int
	fail  wg.PathKind // SetPeerPath refuses this kind, unless it is PathNone
}

func (b *fakeBind) SetPeerPath(k [wg.KeySize]byte, c wg.PathChoice) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if c.Kind == b.fail && c.Kind != wg.PathNone {
		return errors.New("refused")
	}
	b.paths[k] = c
	return nil
}

func (b *fakeBind) SetRelaySender(fn wg.RelaySender) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.send = fn
}

func (b *fakeBind) EnqueueRelayPacket([wg.RelayIDSize]byte, [wg.KeySize]byte, []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.recv++
}

func (b *fakeBind) path(i int) wg.PathChoice {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.paths[pkey(i)]
}

type fakeRelay struct {
	mu       sync.Mutex
	pairs    map[pairID]bool
	fail     map[relayKey]error
	attempts map[relayKey]int
	changes  chan struct{}
	packets  chan relayclient.RelayPacket
	closed   bool
	moved    int // NetworkChanged calls that named a connection
}

func (r *fakeRelay) EnsurePair(_ context.Context, e *controlv1.RelayEntry, k [relayclient.PeerKeySize]byte, _ string) error {
	id, _ := parseRelayID(e.GetRelayId())
	r.mu.Lock()
	defer r.mu.Unlock()
	r.attempts[id]++
	if err := r.fail[id]; err != nil {
		return err
	}
	r.pairs[pairID{id, k}] = true
	return nil
}

func (r *fakeRelay) ClosePair(relay [relayclient.RelayIDSize]byte, k [relayclient.PeerKeySize]byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.pairs, pairID{relay, k})
}

func (r *fakeRelay) PairAdmitted(relay [relayclient.RelayIDSize]byte, k [relayclient.PeerKeySize]byte) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.pairs[pairID{relay, k}]
}

func (r *fakeRelay) ConnectionState(relay [relayclient.RelayIDSize]byte) relayclient.ConnState {
	if r.count(relay) > 0 {
		return relayclient.StateConnected
	}
	var none relayclient.ConnState
	return none
}

func (r *fakeRelay) SendPacket([relayclient.RelayIDSize]byte, [relayclient.PeerKeySize]byte, []byte) error {
	return nil
}
func (r *fakeRelay) NetworkChanged(affected func(local, remote net.Addr) bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if affected(nil, nil) {
		r.moved++
	}
}
func (r *fakeRelay) Packets() <-chan relayclient.RelayPacket { return r.packets }
func (r *fakeRelay) Changes() <-chan struct{}                { return r.changes }
func (r *fakeRelay) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
}

func (r *fakeRelay) count(relay relayKey) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for id := range r.pairs {
		if id.relay == relay {
			n++
		}
	}
	return n
}

func (r *fakeRelay) tries(relay relayKey) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.attempts[relay]
}

// setFail makes a relay fail from now on, or work again with a nil error.
func (r *fakeRelay) setFail(relay relayKey, err error) {
	r.mu.Lock()
	r.fail[relay] = err
	if err != nil {
		for id := range r.pairs {
			if id.relay == relay {
				delete(r.pairs, id)
			}
		}
	}
	r.mu.Unlock()
	select {
	case r.changes <- struct{}{}:
	default:
	}
}

// fakeDirect confirms what the test tells it to. A check of a dead path removes
// it, as the prober does after a missed answer.
type fakeDirect struct {
	mu        sync.Mutex
	paths     map[string]map[netip.AddrPort]time.Time
	dead      bool
	checks    int
	refreshes int
	changes   chan struct{}
}

func (d *fakeDirect) signal() {
	select {
	case d.changes <- struct{}{}:
	default:
	}
}

func (d *fakeDirect) set(i int, remote string, up bool) {
	d.mu.Lock()
	ap := netip.MustParseAddrPort(remote)
	if d.paths[nodeID(i)] == nil {
		d.paths[nodeID(i)] = make(map[netip.AddrPort]time.Time)
	}
	if up {
		d.paths[nodeID(i)][ap] = time.Now()
	} else {
		delete(d.paths[nodeID(i)], ap)
	}
	d.mu.Unlock()
	d.signal()
}

func (d *fakeDirect) setDead(dead bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.dead = dead
}

func (d *fakeDirect) counts() (checks, refreshes int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.checks, d.refreshes
}

func (d *fakeDirect) ConfirmedPaths(id string) []prober.ConfirmedPath {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []prober.ConfirmedPath
	for ap, at := range d.paths[id] {
		out = append(out, prober.ConfirmedPath{PeerNodeID: id, Remote: ap, RTT: 20 * time.Millisecond, ConfirmedAt: at})
	}
	slices.SortFunc(out, func(a, b prober.ConfirmedPath) int { return a.Remote.Compare(b.Remote) })
	return out
}

func (d *fakeDirect) Changes() <-chan struct{} { return d.changes }

func (d *fakeDirect) RefreshPeer(string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.refreshes++
}

func (d *fakeDirect) CheckPath(id string, ap netip.AddrPort) {
	d.mu.Lock()
	d.checks++
	_, known := d.paths[id][ap]
	dead := d.dead
	d.mu.Unlock()
	if !known {
		return
	}
	delay := 10 * time.Millisecond
	if dead {
		delay = prober.ProbeTimeout
	}
	time.AfterFunc(delay, func() {
		d.mu.Lock()
		if _, ok := d.paths[id][ap]; ok {
			if dead {
				delete(d.paths[id], ap)
			} else {
				d.paths[id][ap] = time.Now()
			}
		}
		d.mu.Unlock()
		d.signal()
	})
}

type fixture struct {
	*Manager
	direct     *fakeDirect
	bind       *fakeBind
	relay      *fakeRelay
	authorized func([wg.KeySize]byte) bool
	supported  bool

	mu        sync.Mutex
	announces int
	states    []relayselect.HomeState
	relayPath []bool
	selected  []Event
	traffic   map[peerKey]wg.PeerTraffic
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{
		direct:    &fakeDirect{paths: make(map[string]map[netip.AddrPort]time.Time), changes: make(chan struct{}, 1)},
		bind:      &fakeBind{paths: make(map[peerKey]wg.PathChoice)},
		supported: true,
		relay: &fakeRelay{
			pairs: make(map[pairID]bool), fail: make(map[relayKey]error), attempts: make(map[relayKey]int),
			changes: make(chan struct{}, 1), packets: make(chan relayclient.RelayPacket),
		},
	}
	m, err := New(Config{
		NewRelay: func(authorized func([wg.KeySize]byte) bool) (Relay, error) {
			f.authorized = authorized
			return f.relay, nil
		},
		Bind:      func() Bind { return f.bind },
		Supported: func() bool { return f.supported },
		Direct:    f.direct,
		Overlay:   func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")} },
		Traffic: func(context.Context) (map[[wg.KeySize]byte]wg.PeerTraffic, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			return maps.Clone(f.traffic), nil
		},
		OnSelect: func(e Event) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.selected = append(f.selected, e)
		},
		OnHomeState: func(s relayselect.HomeConnState) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.states = append(f.states, s.State)
		},
		OnAnnounce: func() {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.announces++
		},
		OnRelayPath: func(up bool) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.relayPath = append(f.relayPath, up)
		},
		Jitter: func(d time.Duration) time.Duration { return d },
	})
	if err != nil {
		t.Fatal(err)
	}
	f.Manager = m
	return f
}

func (f *fixture) install(v *controlv1.NetmapSnapshot) map[string]bool {
	managed := f.Prepare(v, 1)
	f.Installed(v, 1)
	synctest.Wait()
	return managed
}

func (f *fixture) lastState() relayselect.HomeState {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.states) == 0 {
		return relayselect.HomeStateUnknown
	}
	return f.states[len(f.states)-1]
}

// run starts Run and returns a function that stops and joins it.
func (f *fixture) run(t *testing.T) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- f.Run(ctx) }()
	synctest.Wait()
	return func() {
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("Run = %v", err)
		}
	}
}

func (f *fixture) want(t *testing.T, i int, kind wg.PathKind) {
	t.Helper()
	if got := f.bind.path(i); got.Kind != kind {
		t.Fatalf("peer %d path kind = %v, want %v", i, got.Kind, kind)
	}
}

func TestNewRequiresDependencies(t *testing.T) {
	if _, err := New(Config{}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("New = %v", err)
	}
}

func TestAB08_RelayPath_NoTokenNoPath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		// AB-08: without a token the pair is refused and the peer has no path.
		f.relay.fail[rid(t, relayA)] = relayclient.ErrPairRefused
		stop := f.run(t)
		defer stop()
		managed := f.install(viewOf([]string{relayA}, peerView(1, relayA), peerView(2, "")))
		if !managed[nodeID(1)] || managed[nodeID(2)] {
			t.Fatalf("managed = %v", managed)
		}
		f.want(t, 1, wg.PathNone)
		f.relay.setFail(rid(t, relayA), nil)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if got := f.bind.path(1); got.Kind != wg.PathRelay || got.RelayID != rid(t, relayA) {
			t.Fatalf("path = %+v", got)
		}
		if _, set := f.bind.paths[pkey(2)]; set {
			t.Fatal("a peer without a home relay must keep its Phase 1 configuration")
		}
	})
}

func TestAB10_RelayPath_FailsClosed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		stop := f.run(t)
		defer stop()
		f.install(viewOf([]string{relayA}, peerView(1, relayA), peerView(2, relayA, admin)))
		f.want(t, 1, wg.PathRelay)
		f.want(t, 2, wg.PathRelay)

		f.relay.setFail(rid(t, relayA), relayclient.ErrDialFailed)
		synctest.Wait()
		f.want(t, 1, wg.PathNone) // AB-10
		f.want(t, 2, wg.PathNone) // an unconfirmed admin endpoint is no path (ADR-185)
		if want := []bool{true, false}; !slices.Equal(f.relayPath, want) {
			t.Fatalf("relay path events = %v, want %v", f.relayPath, want)
		}
		f.relay.setFail(rid(t, relayA), nil)
		time.Sleep(3 * time.Second)
		synctest.Wait()
		f.want(t, 1, wg.PathRelay)
	})
}

func TestAB12_RelayPath_RemovedPeerLosesPathBeforeInstall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		stop := f.run(t)
		defer stop()
		f.install(viewOf([]string{relayA}, peerView(1, relayA), peerView(2, relayA)))
		if !f.authorized(pkey(1)) {
			t.Fatal("peer 1 must be authorized")
		}
		f.Prepare(viewOf([]string{relayA}, peerView(2, relayA)), 1)
		f.want(t, 1, wg.PathNone)
		if f.authorized(pkey(1)) {
			t.Fatal("a removed peer must not be authorized (AB-12)")
		}
		synctest.Wait()
		if got := f.relay.count(rid(t, relayA)); got != 1 {
			t.Fatalf("pairs = %d, want 1", got)
		}
		f.Clear()
		synctest.Wait()
		f.want(t, 2, wg.PathNone)
		if f.authorized(pkey(2)) || f.relay.count(rid(t, relayA)) != 0 {
			t.Fatal("Clear must remove every authorization and pair")
		}
	})
}

func TestKeepsLastKnownRelayWhileInMap(t *testing.T) {
	f := newFixture(t)
	both := []string{relayA, relayB}
	for _, tc := range []struct {
		name  string
		view  *controlv1.NetmapSnapshot
		minor uint32
		want  string
	}{
		{"named", viewOf(both, peerView(1, relayA)), 1, relayA},
		{"empty keeps last", viewOf(both, peerView(1, "")), 1, relayA},
		{"new wins", viewOf(both, peerView(1, relayB)), 1, relayB},
		{"last left the map", viewOf([]string{relayA}, peerView(1, "")), 1, ""},
		{"protocol 1.0", viewOf(both, peerView(1, relayA)), 0, ""},
	} {
		managed := f.Prepare(tc.view, tc.minor)
		f.Installed(tc.view, tc.minor)
		if managed[nodeID(1)] != (tc.want != "") || f.peers[0].relay != tc.want {
			t.Fatalf("%s: managed=%v relay=%q, want %q", tc.name, managed, f.peers[0].relay, tc.want)
		}
	}
	f.supported = false
	if got := f.Prepare(viewOf(both, peerView(1, relayA)), 1); len(got) != 0 {
		t.Fatalf("managed = %v on a data plane without path support", got)
	}
}

func TestHomeIsAnnouncedOnlyOnceConnected(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		a, b := rid(t, relayA), rid(t, relayB)
		stop := f.run(t)
		defer stop()
		// The peer has no home relay yet, so only the anchor pair connects us.
		f.install(viewOf([]string{relayA, relayB}, peerView(1, "")))
		f.SetHome(relayA)
		synctest.Wait()
		if got, ok := f.AnnouncedHome(); !ok || got != relayA || f.relay.count(a) != 1 || f.lastState() != relayselect.HomeStateUp {
			t.Fatalf("announced=%q pairs=%d state=%v", got, f.relay.count(a), f.lastState())
		}

		f.relay.setFail(b, relayclient.ErrDialFailed)
		f.SetHome(relayB)
		synctest.Wait()
		if got, _ := f.AnnouncedHome(); got != relayA || f.lastState() != relayselect.HomeStateDown {
			t.Fatalf("announced=%q state=%v while the new home is unreachable", got, f.lastState())
		}
		f.relay.setFail(b, nil)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if got, _ := f.AnnouncedHome(); got != relayB || f.announces != 2 {
			t.Fatalf("announced=%q after %d announcements", got, f.announces)
		}
		if f.relay.count(a) != 1 {
			t.Fatal("the old home must stay connected during the grace period")
		}
		time.Sleep(oldHomeGrace + time.Second)
		synctest.Wait()
		if f.relay.count(a) != 0 || f.relay.count(b) != 1 {
			t.Fatalf("pairs after grace: old=%d new=%d", f.relay.count(a), f.relay.count(b))
		}
	})
}

// A slow report of an old home state must not arrive after a newer one, or the
// selector would replace a connected relay.
func TestHomeStatesAreReportedInOrder(t *testing.T) {
	f := newFixture(t)
	a := rid(t, relayA)
	view := viewOf([]string{relayA}, peerView(1, ""))
	f.Prepare(view, 1)
	f.Installed(view, 1)
	entered, release := make(chan struct{}), make(chan struct{})
	var mu sync.Mutex
	var got []relayselect.HomeState
	f.cfg.OnHomeState = func(s relayselect.HomeConnState) {
		if s.State == relayselect.HomeStateDown {
			close(entered)
			<-release
		}
		mu.Lock()
		defer mu.Unlock()
		got = append(got, s.State)
	}
	f.sender.Store(&relayBox{f.relay})

	var wg sync.WaitGroup
	wg.Go(func() { f.SetHome(relayA) })
	<-entered
	f.relay.mu.Lock()
	f.relay.pairs[pairID{a, pkey(1)}] = true
	f.relay.mu.Unlock()
	newer := make(chan struct{})
	wg.Go(func() { f.refresh(nil); close(newer) })
	select {
	case <-newer:
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	wg.Wait()
	if len(got) != 2 || got[1] != relayselect.HomeStateUp {
		t.Fatalf("reported states = %v, want the newest last", got)
	}
}

func TestMissingControllerIsNoRelayFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		a := rid(t, relayA)
		f.relay.fail[a] = relayclient.ErrDialFailed
		stop := f.run(t)
		defer stop()
		f.install(viewOf([]string{relayA}, peerView(1, relayA)))
		f.SetHome(relayA)
		synctest.Wait()
		if f.lastState() != relayselect.HomeStateDown {
			t.Fatalf("state = %v, want down", f.lastState())
		}
		f.relay.setFail(a, relayclient.ErrControllerUnreachable)
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if f.lastState() != relayselect.HomeStateUnknown {
			t.Fatalf("state = %v, want unknown", f.lastState())
		}
		time.Sleep(5 * time.Minute)
		f.relay.setFail(a, nil)
		f.ControllerReady()
		synctest.Wait()
		f.want(t, 1, wg.PathRelay) // without waiting for the back-off
	})
}

func TestPairsShareTheBackoffOfADeadRelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		a := rid(t, relayA)
		f.relay.fail[a] = relayclient.ErrDialFailed
		stop := f.run(t)
		defer stop()
		peers := make([]*controlv1.PeerView, 49)
		for i := range peers {
			peers[i] = peerView(i+1, relayA)
		}
		f.install(viewOf([]string{relayA}, peers...))
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		// Steps of 1, 2, 4, ... 60 s give at most 16 rounds of 49 pairs.
		if got := f.relay.tries(a); got > 16*49 {
			t.Fatalf("%d attempts in 10 minutes", got)
		}
	})
}

// A relay that failed in the old network is tried at once in the new one (ADR-189).
func TestNetworkChangeRetriesRelaysAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		yes := func(_, _ net.Addr) bool { return true }
		f.NetworkChanged(yes) // before Run there is nothing to close
		f.relay.fail[rid(t, relayA)] = relayclient.ErrDialFailed
		stop := f.run(t)
		defer stop()
		f.install(viewOf([]string{relayA}, peerView(1, relayA)))
		time.Sleep(5 * time.Minute) // the back-off is at its maximum
		f.relay.mu.Lock()
		delete(f.relay.fail, rid(t, relayA))
		f.relay.mu.Unlock()
		f.want(t, 1, wg.PathNone)
		f.NetworkChanged(yes)
		synctest.Wait()
		f.want(t, 1, wg.PathRelay)
		if f.relay.moved != 1 {
			t.Fatalf("relay client was told %d times, want 1", f.relay.moved)
		}
	})
}

func TestStopRemovesRelayPathsAndClosesTheClient(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		stop := f.run(t)
		if err := f.Run(t.Context()); !errors.Is(err, ErrAlreadyRunning) {
			t.Fatalf("second Run = %v", err)
		}
		f.install(viewOf([]string{relayA}, peerView(1, relayA)))
		f.relay.packets <- relayclient.RelayPacket{RelayID: rid(t, relayA), PeerKey: pkey(1)}
		synctest.Wait()
		if f.bind.recv != 1 || f.bind.send(rid(t, relayA), pkey(1), nil) != nil {
			t.Fatal("packets must flow in both directions")
		}
		stop()
		f.want(t, 1, wg.PathNone)
		if !f.relay.closed || !errors.Is(f.bind.send(rid(t, relayA), pkey(1), nil), errNoRelay) {
			t.Fatal("a stopped manager must refuse packets")
		}
	})
}

func TestFormattingIsRedacted(t *testing.T) {
	f := newFixture(t)
	f.Installed(viewOf([]string{relayA}, peerView(1, relayA, admin)), 1)
	for _, s := range []string{fmt.Sprintf("%v %+v %#v", f.Manager, f.Manager, f.Manager), fmt.Sprintf("%+v", f.cfg), f.LogValue().String()} {
		for _, secret := range []string{relayA, nodeID(1), admin} {
			if strings.Contains(s, secret) {
				t.Fatalf("formatted state contains %q", secret)
			}
		}
	}
}

const directAddr = "198.18.7.7:41641"

func (f *fixture) wantEvents(t *testing.T, want ...Event) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if !slices.Equal(f.selected, want) {
		t.Fatalf("events = %v, want %v", f.selected, want)
	}
}

func pass(d time.Duration) {
	time.Sleep(d)
	synctest.Wait()
}

func TestPathSelect_UpgradeKeepsTheRelayPair(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		defer f.run(t)()
		f.install(viewOf([]string{relayA}, peerView(1, relayA)))
		f.direct.set(1, directAddr, true)
		pass(trialHold - time.Second)
		f.want(t, 1, wg.PathRelay)
		pass(2 * time.Second)
		if got := f.bind.path(1); got.Kind != wg.PathDirect || got.Direct != netip.MustParseAddrPort(directAddr) {
			t.Fatalf("path = %+v", got)
		}
		pass(time.Minute)
		if f.relay.count(rid(t, relayA)) != 1 || !slices.Equal(f.relayPath, []bool{true}) {
			t.Fatal("the relay pair must stay open as standby (ADR-185)")
		}
		// A new view of the same peer does not restart the selection.
		f.install(viewOf([]string{relayA}, peerView(1, relayA), peerView(2, relayA)))
		f.want(t, 1, wg.PathDirect)

		f.direct.set(1, directAddr, false)
		synctest.Wait()
		f.want(t, 1, wg.PathRelay)
		if _, refreshes := f.direct.counts(); refreshes != 1 {
			t.Fatalf("%d refreshes after the loss, want 1", refreshes)
		}
		f.wantEvents(t, EventUpgraded, EventFallback)
	})
}

func TestAB10_PathSelect_FailsClosed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.relay.fail[rid(t, relayA)] = relayclient.ErrDialFailed
		stop := f.run(t)
		f.install(viewOf([]string{relayA}, peerView(1, relayA, admin)))
		f.want(t, 1, wg.PathNone)
		f.direct.set(1, directAddr, true)
		pass(trialHold - time.Second)
		f.want(t, 1, wg.PathNone) // the trial opens nothing either
		pass(2 * time.Second)
		f.want(t, 1, wg.PathDirect)
		f.direct.set(1, directAddr, false)
		synctest.Wait()
		f.want(t, 1, wg.PathNone)

		f.direct.set(1, directAddr, true)
		pass(lostCooldown + trialHold + 2*time.Second)
		f.want(t, 1, wg.PathDirect)
		stop()
		f.want(t, 1, wg.PathNone)
	})
}

func TestAB07_PathSelect_ForbiddenAddressRejected(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		defer f.run(t)()
		f.install(viewOf([]string{relayA}, peerView(1, relayA)))
		for _, remote := range []string{"100.64.0.9:41641", "127.0.0.1:41641", "192.0.2.1:41641", "[100::1]:41641"} {
			f.direct.set(1, remote, true)
		}
		pass(time.Minute)
		f.want(t, 1, wg.PathRelay)
		f.wantEvents(t, EventDirectRejected)
		if checks, _ := f.direct.counts(); checks != 0 {
			t.Fatalf("%d checks of forbidden addresses", checks)
		}
	})
}

func TestAB12_PathSelect_RemovedPeerStartsAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		defer f.run(t)()
		view := viewOf([]string{relayA}, peerView(1, relayA))
		f.install(view)
		f.direct.set(1, directAddr, true)
		pass(trialHold + time.Second)
		f.want(t, 1, wg.PathDirect)
		f.Prepare(viewOf([]string{relayA}), 1)
		f.want(t, 1, wg.PathNone)
		f.Installed(viewOf([]string{relayA}), 1)
		f.install(view)
		f.want(t, 1, wg.PathRelay)
		pass(trialHold + time.Second)
		f.want(t, 1, wg.PathDirect)
		f.Clear()
		synctest.Wait()
		f.want(t, 1, wg.PathNone)
	})
}

// A path that cannot be set leaves none, not the previous one.
func TestAB10_PathSelect_SetPeerPathErrorCloses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		defer f.run(t)()
		f.install(viewOf([]string{relayA}, peerView(1, relayA)))
		pass(time.Second)
		f.want(t, 1, wg.PathRelay)
		f.bind.mu.Lock()
		f.bind.fail = wg.PathDirect
		f.bind.mu.Unlock()
		f.direct.set(1, directAddr, true)
		pass(trialHold + 3*time.Second)
		f.want(t, 1, wg.PathNone)
	})
}

// Without counters, only the relayed packet of the peer shows the dead path.
func TestPathSelect_RelayedPacketChecksTheDirectPath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		defer f.run(t)()
		f.install(viewOf([]string{relayA}, peerView(1, relayA)))
		f.direct.set(1, directAddr, true)
		pass(trialHold + time.Minute)
		f.want(t, 1, wg.PathDirect)

		f.direct.setDead(true)
		f.relay.packets <- relayclient.RelayPacket{RelayID: rid(t, relayA), PeerKey: pkey(1), Data: make([]byte, 32)}
		pass(prober.ProbeTimeout + 100*time.Millisecond)
		f.want(t, 1, wg.PathRelay)
		f.wantEvents(t, EventUpgraded, EventFallback)
	})
}

func TestPathSelect_DeadPathIsLeftWithin10s(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		defer f.run(t)()
		f.install(viewOf([]string{relayA}, peerView(1, relayA)))
		f.direct.set(1, directAddr, true)
		count := func(received, sent uint64) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.traffic = map[peerKey]wg.PeerTraffic{pkey(1): {Received: received, Sent: sent}}
		}
		count(100, 100)
		pass(trialHold + 3*time.Second)
		f.want(t, 1, wg.PathDirect)

		f.direct.setDead(true)
		count(100, 200)
		pass(10 * time.Second) // ADR-127
		f.want(t, 1, wg.PathRelay)
		f.wantEvents(t, EventUpgraded, EventFallback)
	})
}
