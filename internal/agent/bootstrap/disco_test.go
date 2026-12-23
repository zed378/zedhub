package bootstrap

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/disco"
	"github.com/zed378/zedhub/internal/agent/keys"
	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	"github.com/zed378/zedhub/internal/agent/wg"
	discowire "github.com/zed378/zedhub/internal/disco"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"golang.zx2c4.com/wireguard/conn"
)

const (
	discoNet   = "11111111-1111-4111-8111-111111111111"
	discoNodeA = "22222222-2222-4222-8222-222222222222"
	discoNodeB = "33333333-3333-4333-8333-333333333333"
)

type muxHolder struct{ bind atomic.Pointer[wg.MuxBind] }

func (h *muxHolder) MuxBind() *wg.MuxBind { return h.bind.Load() }

type recordedEvents struct {
	mu   sync.Mutex
	seen []string
}

func (r *recordedEvents) Disco(event, reason string, _ bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen = append(r.seen, event+"/"+reason)
}

func (r *recordedEvents) has(entry string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Contains(r.seen, entry)
}

type discoNode struct {
	*discoService
	holder *muxHolder
	pub    [discowire.PublicKeyBytes]byte
	events *recordedEvents
}

func newDiscoNode(t *testing.T, nodeID string) *discoNode {
	t.Helper()
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	n := &discoNode{holder: &muxHolder{}, pub: id.PublicKeys().Disco, events: &recordedEvents{}}
	if n.discoService, err = newDisco(discoNet, nodeID, n.holder, id, &lateHints{}, n.events); err != nil {
		t.Fatal(err)
	}
	n.eventInterval = 5 * time.Millisecond
	return n
}

// open binds a loopback socket and drains it as the WireGuard device does.
func (n *discoNode) open(t *testing.T) netip.AddrPort {
	t.Helper()
	bind := wg.NewMuxBind(conn.NewStdNetBind())
	receivers, port, err := bind.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	var wgroup sync.WaitGroup
	for _, receive := range receivers {
		wgroup.Go(func() {
			size := bind.BatchSize()
			bufs, sizes, eps := make([][]byte, size), make([]int, size), make([]conn.Endpoint, size)
			for i := range bufs {
				bufs[i] = make([]byte, 2048)
			}
			for {
				if _, err := receive(bufs, sizes, eps); err != nil {
					return
				}
			}
		})
	}
	t.Cleanup(func() { _ = bind.Close(); wgroup.Wait() })
	n.holder.bind.Store(bind)
	return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
}

func (n *discoNode) start(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); _ = n.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
}

func viewOf(nodeID string, pub []byte) agentnetmap.CandidateView {
	return agentnetmap.CandidateView{EffectiveView: &controlv1.NetmapSnapshot{
		Peers: []*controlv1.PeerView{{NodeId: nodeID, DiscoPublicKey: pub}},
	}}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestDiscoService_AnswersPeerOverSharedSocket(t *testing.T) {
	a, b := newDiscoNode(t, discoNodeA), newDiscoNode(t, discoNodeB)
	a.start(t)
	b.start(t)
	// The services run before their devices exist, as they do in the daemon.
	a.open(t)
	addrB := b.open(t)
	if err := (discoApplier{stubApplier{}, a.discoService}).ApplyView(t.Context(), viewOf(discoNodeB, b.pub[:])); err != nil {
		t.Fatal(err)
	}
	if err := (discoApplier{stubApplier{}, b.discoService}).ApplyView(t.Context(), viewOf(discoNodeA, a.pub[:])); err != nil {
		t.Fatal(err)
	}
	if err := a.manager.SendPing(t.Context(), discoNodeB, addrB); err != nil {
		t.Fatal(err)
	}
	select {
	case c := <-a.manager.Confirmations():
		if c.PeerNodeID != discoNodeB || c.Remote != addrB || c.LocalPort != a.localPort() || c.LocalPort == 0 {
			t.Fatal("the confirmation names another path")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no confirmation")
	}
	eventually(t, "the probe event", func() bool { return a.events.has("disco_probe/none") })

	// B loses the grant: the same probe gets no answer.
	if err := (discoApplier{stubApplier{}, b.discoService}).ApplyView(t.Context(), agentnetmap.CandidateView{EffectiveView: &controlv1.NetmapSnapshot{}}); err != nil {
		t.Fatal(err)
	}
	if err := a.manager.SendPing(t.Context(), discoNodeB, addrB); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the unknown-peer event", func() bool { return b.events.has("disco_probe/unknown_peer") })
	if len(a.manager.Confirmations()) != 0 {
		t.Fatal("a peer without a grant answered a probe")
	}
}

func TestAB10_DiscoApplierFailsClosed(t *testing.T) {
	peer, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	pub := peer.PublicKeys().Disco
	known := func(n *discoNode) bool {
		n.open(t)
		return !errors.Is(n.manager.SendPing(t.Context(), discoNodeB, netip.MustParseAddrPort("127.0.0.1:9")), disco.ErrUnknownPeer)
	}
	refused := errors.New("refused")
	for name, step := range map[string]func(*discoNode){
		"apply failed": func(n *discoNode) {
			_ = (discoApplier{stubApplier{refused}, n.discoService}).ApplyView(t.Context(), viewOf(discoNodeB, pub[:]))
		},
		"integrity error": func(n *discoNode) {
			(discoApplier{stubApplier{}, n.discoService}).OnIntegrityError(t.Context(), refused)
		},
		"lease expired": func(n *discoNode) { n.clearPeers() },
		"no disco key":  func(n *discoNode) { n.setPeers(viewOf(discoNodeB, nil)) },
	} {
		t.Run(name, func(t *testing.T) {
			n := newDiscoNode(t, discoNodeA)
			n.setPeers(viewOf(discoNodeB, pub[:]))
			if !known(n) {
				t.Fatal("the installed peer is unknown")
			}
			step(n)
			if known(n) {
				t.Fatal("the peer stays reachable for probes")
			}
		})
	}
}

func TestDiscoService_RunLeavesNoPeers(t *testing.T) {
	n := newDiscoNode(t, discoNodeA)
	n.setPeers(viewOf(discoNodeB, newDiscoNode(t, discoNodeB).pub[:]))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := n.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if err := n.manager.SendPing(t.Context(), discoNodeB, netip.MustParseAddrPort("127.0.0.1:9")); !errors.Is(err, disco.ErrUnknownPeer) {
		t.Fatalf("err = %v, want ErrUnknownPeer", err)
	}
	if err := (&lateHints{}).RequestCallMeMaybe(t.Context(), discoNodeB); !errors.Is(err, control.ErrDiscoUnavailable) {
		t.Fatalf("err = %v, want ErrDiscoUnavailable", err)
	}
}

func TestDiscoService_HintAndKeyEvents(t *testing.T) {
	n := newDiscoNode(t, discoNodeA)
	n.setPeers(viewOf(discoNodeB, newDiscoNode(t, discoNodeB).pub[:]))
	n.start(t)
	n.keyAnswer(true)
	n.keyAnswer(false)
	if !n.events.has("disco_key/registered") || !n.events.has("disco_key/refused") {
		t.Fatal("key registration results are not reported")
	}
	// The reporter compares with the counters it saw first.
	eventually(t, "hint events", func() bool {
		n.hint(discoNodeB)
		n.hint(discoNet)
		return n.events.has("disco_hint/cooldown") && n.events.has("disco_hint/unknown_peer")
	})
}
