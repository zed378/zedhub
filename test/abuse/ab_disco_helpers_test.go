package abuse

import (
	"bytes"
	"context"
	"crypto/tls"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	agentctl "github.com/zed378/zedhub/internal/agent/control"
	probe "github.com/zed378/zedhub/internal/agent/disco"
	"github.com/zed378/zedhub/internal/agent/keys"
	agentmap "github.com/zed378/zedhub/internal/agent/netmap"
	"github.com/zed378/zedhub/internal/agent/wg"
	"github.com/zed378/zedhub/internal/controller/challenge"
	"github.com/zed378/zedhub/internal/controller/netmap"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/disco"
	v1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"golang.zx2c4.com/wireguard/conn"
	"google.golang.org/protobuf/proto"
)

func discoOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func discoIdentity(t *testing.T) *keys.Identity {
	t.Helper()
	id, err := keys.Generate()
	discoOK(t, err)
	return id
}

// AB-07: capture every inner send, including packets outside the disco classifier.
type discoBind struct {
	from netip.AddrPort
	data []byte
	sent chan discoSend
	fail error
}

type discoSend struct {
	destination string
	data        []byte
}

func (b *discoBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	return []conn.ReceiveFunc{func(p [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		sizes[0] = copy(p[0], b.data)
		sizes[1] = copy(p[1], discoWGPacket[:])
		for i := range 2 {
			eps[i] = &conn.StdNetEndpoint{AddrPort: b.from}
		}
		return 2, nil
	}}, port, nil
}
func (*discoBind) BatchSize() int       { return 2 }
func (*discoBind) Close() error         { return nil }
func (*discoBind) SetMark(uint32) error { return nil }
func (*discoBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	return &conn.StdNetEndpoint{AddrPort: ap}, err
}
func (b *discoBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	for _, p := range bufs {
		select {
		case b.sent <- discoSend{ep.DstToString(), bytes.Clone(p)}:
		default:
			return probe.ErrSendFailed
		}
	}
	return b.fail
}

var discoWGPacket = [32]byte{4, 0, 0, 0, 7}
var discoAddr = netip.MustParseAddrPort("192.0.2.81:41641")

type discoSource chan probe.Packet

func (s discoSource) DiscoPackets() <-chan probe.Packet { return s }

type discoDeriver struct {
	*keys.Identity
	calls atomic.Int32
}

func (d *discoDeriver) DeriveDiscoPairKeys(network, local, peer string, key [32]byte) (disco.PairKeys, error) {
	d.calls.Add(1)
	return d.Identity.DeriveDiscoPairKeys(network, local, peer, key)
}

type discoRig struct {
	*probe.Manager
	bind     *discoBind
	mux      *wg.MuxBind
	recv     conn.ReceiveFunc
	source   discoSource
	local    *discoDeriver
	peer     *keys.Identity
	path     wg.PathChoice
	endpoint conn.Endpoint
	slot     netip.AddrPort
}

func newDiscoRig(t *testing.T) *discoRig {
	t.Helper()
	b := &discoBind{sent: make(chan discoSend, 64)}
	r := &discoRig{bind: b, mux: wg.NewMuxBind(b), local: &discoDeriver{Identity: discoIdentity(t)}, peer: discoIdentity(t),
		path: wg.PathChoice{Kind: wg.PathDirect, Direct: netip.MustParseAddrPort("198.51.100.7:51820")}}
	fns, _, err := r.mux.Open(51820)
	discoOK(t, err)
	t.Cleanup(func() { _ = r.mux.Close() })
	r.recv = fns[0]
	key := r.peer.PublicKeys().Node
	r.slot, err = r.mux.RegisterPeerPath(key)
	discoOK(t, err)
	discoOK(t, r.mux.SetPeerPath(key, r.path))
	r.endpoint, err = r.mux.ParseEndpoint(r.slot.String())
	discoOK(t, err)
	r.restart(t)
	return r
}

func (r *discoRig) restart(t *testing.T) {
	t.Helper()
	if r.Manager != nil {
		r.Close()
	}
	r.source = make(discoSource, 16)
	m, err := probe.New(r.mux, r.source, r.local, nil, probe.WithLocalPort(r.mux.Port))
	discoOK(t, err)
	r.Manager = m
	m.SetPeers(abCtrlNetUUID, abCtrlNodeUUID, []probe.Peer{{NodeID: abCtrlPeerUUID, DiscoPublicKey: r.peer.PublicKeys().Disco}})
	t.Cleanup(m.Close)
	go func() { _ = m.Run(t.Context()) }()
	synctest.Wait()
}

func (r *discoRig) pair(t *testing.T, id *keys.Identity, network, node string) disco.PairKeys {
	t.Helper()
	pair, err := id.DeriveDiscoPairKeys(network, node, abCtrlNodeUUID, r.local.PublicKeys().Disco)
	discoOK(t, err)
	t.Cleanup(pair.Clear)
	return pair
}

func (r *discoRig) inject(t *testing.T, from netip.AddrPort, packet []byte) {
	t.Helper()
	if !r.mixedBatch(from, packet) {
		t.Fatal("mixed batch lost WireGuard traffic or passed a probe to WireGuard")
	}
}

func (r *discoRig) mixedBatch(from netip.AddrPort, packet []byte) bool {
	r.bind.from, r.bind.data = from, packet
	p := [][]byte{make([]byte, len(packet)), make([]byte, 32)}
	sizes := make([]int, 2)
	eps := make([]conn.Endpoint, 2)
	n, err := r.recv(p, sizes, eps)
	return err == nil && n == 2 && sizes[0] == 0 && sizes[1] == 32 && bytes.Equal(p[1], discoWGPacket[:]) && eps[1] != nil && eps[1].DstToString() == from.String()
}

// AB-07: drain only on demand so the real MuxBind queue can saturate. The two
// packages expose distinct named packet types with the same wire representation.
func (r *discoRig) drain(t *testing.T) {
	t.Helper()
	for len(r.mux.DiscoPackets()) > 0 {
		r.source <- probe.Packet(<-r.mux.DiscoPackets())
	}
	synctest.Wait()
	if len(r.source) != 0 {
		t.Fatal("probe worker did not consume input")
	}
}

func (r *discoRig) checkPath(t *testing.T) {
	t.Helper()
	path, ok := r.mux.PeerPath(r.peer.PublicKeys().Node)
	ep, err := r.mux.ParseEndpoint(r.slot.String())
	if !ok || path != r.path || err != nil || ep != r.endpoint || ep.DstToString() != r.slot.String() {
		t.Fatal("WireGuard endpoint or peer path changed")
	}
}

func (r *discoRig) receive(t *testing.T, from netip.AddrPort, data []byte, replies int) {
	t.Helper()
	r.inject(t, from, data)
	r.drain(t)
	r.checkPath(t)
	if len(r.bind.sent) != replies || len(r.Confirmations()) != 0 || r.Stats().Confirmed != 0 {
		t.Fatal("unexpected output or path confirmation")
	}
}

func (r *discoRig) take(t *testing.T) []byte {
	t.Helper()
	if len(r.bind.sent) != 1 {
		t.Fatal("expected exactly one datagram")
	}
	sent := <-r.bind.sent
	p := sent.data
	if sent.destination != discoAddr.String() || len(p) != 126 || disco.Classify(p) != disco.KindV1 {
		t.Fatal("unexpected outbound datagram")
	}
	return p
}

type discoController struct {
	*p105Harness
	streamAddr string
	hub        *netmap.Hub
	ctx        context.Context
}

func newDiscoController(t *testing.T) *discoController {
	t.Helper()
	h := newP105Harness(t)
	hub, err := netmap.NewHub(netmap.HubConfig{Repo: h.repo, HistoryEpoch: 175, Now: h.clock.Now})
	discoOK(t, err)
	handler, err := challenge.NewHandler(challenge.HandlerConfig{ControllerID: "controller.test", Repo: h.repo, Pepper: h.pep, MonoNow: h.clock.Now, WallNow: h.clock.Now})
	discoOK(t, err)
	_, ln := startABServer(t, transport.ServerConfig{Certificates: []tls.Certificate{h.pki.serverCert}, ChallengeHandler: handler, NetmapStreamer: hub, Disco: hub})
	ctx, cancel := context.WithTimeout(t.Context(), 2500*time.Millisecond)
	t.Cleanup(cancel)
	return &discoController{p105Harness: h, hub: hub, ctx: ctx, streamAddr: ln.Addr().String()}
}

type discoNode struct {
	network, id store.ID
	identity    *keys.Identity
}

func (h *discoController) enroll(t *testing.T, network store.ID) discoNode {
	t.Helper()
	id := discoIdentity(t)
	_, credential := h.issueKey(t, network, false, time.Hour)
	op := newID(t)
	self, err := runOneEnrollRPC(t, h.p105Harness, id, network, credential, op[:])
	discoOK(t, err)
	node, err := store.ParseID(self.GetNodeId())
	discoOK(t, err)
	return discoNode{network, node, id}
}

func (n discoNode) auth(t *testing.T) *agentctl.MachineAuthenticator {
	t.Helper()
	auth, err := agentctl.NewMachineAuthenticator(agentctl.MachineAuthenticatorConfig{Identity: n.identity, ControllerID: "controller.test", NetworkID: n.network.String(), NodeID: n.id.String()})
	discoOK(t, err)
	return auth
}

func (h *discoController) disable(t *testing.T, n discoNode) {
	t.Helper()
	now := h.clock.Now().Unix()
	_, err := h.repo.TransitionNodeState(h.ctx, store.TransitionNodeStateParams{NetworkID: n.network, NodeID: n.id, ToState: store.NodeStateDisabled, NowUnix: now, Audit: auditFor("node.disable", "node", &n.id, now)})
	discoOK(t, err)
}

type discoClient struct {
	*agentmap.Receiver
	client  *agentctl.Client
	views   chan *v1.NetmapEnvelope
	hints   chan string
	answers chan bool
	done    chan struct{}
	err     error
}

func (c *discoClient) HandleNetmap(ctx context.Context, env *v1.NetmapEnvelope) error {
	if err := c.Receiver.HandleNetmap(ctx, env); err != nil {
		return err
	}
	select {
	case c.views <- env:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *discoController) connect(t *testing.T, n discoNode, minor uint32) *discoClient {
	t.Helper()
	pub := n.identity.PublicKeys()
	receiver, err := agentmap.NewReceiver(agentmap.ReceiverConfig{NetworkID: n.network.String(), NodeID: n.id.String(), SelfNodePubKey: pub.Node, Applier: &receiverRecordingApplier{}, MonoNow: h.clock.Now, WallNow: h.clock.Now})
	discoOK(t, err)
	c := &discoClient{Receiver: receiver, views: make(chan *v1.NetmapEnvelope, 8), hints: make(chan string, 16), answers: make(chan bool, 2), done: make(chan struct{})}
	c.client, err = agentctl.NewClient(agentctl.ClientConfig{
		ControllerURL: "https://" + h.streamAddr, RootCAs: h.pki.caPool, Authenticator: n.auth(t), NetmapHandler: c,
		OfferHello: &v1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MaximumMinor: minor},
		Disco:      &agentctl.DiscoConfig{PublicKey: pub.Disco, OnHint: func(id string) { c.hints <- id }, OnKeyAnswer: func(ok bool) { c.answers <- ok }},
	})
	discoOK(t, err)
	ctx, cancel := context.WithCancel(h.ctx)
	go func() { defer close(c.done); c.err = c.client.DialAndRunOnce(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-c.done:
		case <-time.After(time.Second):
			t.Error("client did not stop")
		}
	})
	if minor == 1 && !discoNext(t, c, c.answers) {
		t.Fatal("key registration refused")
	}
	return c
}

func discoNext[T any](t *testing.T, c *discoClient, ch <-chan T) T {
	t.Helper()
	select {
	case item := <-ch:
		return item
	case <-c.done:
		t.Fatalf("control stream ended: %v", c.err)
	case <-time.After(time.Second):
		t.Fatal("missing control event")
	}
	var zero T
	return zero
}

// AB-12: the agent API reports send completion only. Read the actual answer
// from an authenticated 1.1 stream to compare delivered and denied requests.
func (h *discoController) subscribe(t *testing.T, n discoNode) v1.ControlService_ConnectClient {
	t.Helper()
	s, err := dialControlRawConn(t, h.streamAddr, h.pki).Connect(h.ctx)
	discoOK(t, err)
	hello := discoExchange(t, s, &v1.AgentMessage{Payload: &v1.AgentMessage_Hello{Hello: &v1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MaximumMinor: 1}}})
	if hello.GetHello().GetSelectedMinor() != 1 {
		t.Fatal("expected protocol 1.1")
	}
	ver := controlproto.ProtocolVersion{Major: 1, Minor: 1}
	auth := n.auth(t)
	req, err := auth.PrepareChallenge(h.ctx, ver)
	discoOK(t, err)
	ch := discoExchange(t, s, &v1.AgentMessage{Payload: &v1.AgentMessage_ChallengeRequest{ChallengeRequest: req}})
	proof, err := auth.SignChallenge(h.ctx, ver, ch.GetChallenge())
	discoOK(t, err)
	discoOK(t, auth.OnAuthenticated(h.ctx, discoExchange(t, s, proof)))
	msg := discoExchange(t, s, &v1.AgentMessage{Payload: &v1.AgentMessage_NetmapRequest{NetmapRequest: &v1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 1}}})
	if msg.GetNetmap().GetSnapshot() == nil {
		t.Fatal("missing initial view")
	}
	return s
}

func discoExchange(t *testing.T, s v1.ControlService_ConnectClient, req *v1.AgentMessage) *v1.ControllerMessage {
	t.Helper()
	discoOK(t, s.Send(req))
	msg, err := s.Recv()
	discoOK(t, err)
	return msg
}

func discoCall(t *testing.T, s v1.ControlService_ConnectClient, id store.ID) {
	t.Helper()
	got := discoExchange(t, s, &v1.AgentMessage{Payload: &v1.AgentMessage_CallMeMaybeRequest{CallMeMaybeRequest: &v1.CallMeMaybeRequest{TargetNodeId: id.String()}}})
	want := &v1.ControllerMessage{Payload: &v1.ControllerMessage_CallMeMaybeResponse{CallMeMaybeResponse: &v1.CallMeMaybeResponse{}}}
	if !proto.Equal(got, want) {
		t.Fatal("expected uniform empty hint response")
	}
}
