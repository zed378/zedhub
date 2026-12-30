package abuse

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/admin"
	"github.com/zed378/zedhub/internal/controller/ipam"
	"github.com/zed378/zedhub/internal/controller/netmap"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/dnsconf"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
	"google.golang.org/protobuf/proto"
)

const (
	stalledWindow      = 2048
	stallWriteDeadline = controlproto.StreamWriteDeadline
	stallFanoutLimit   = 5 * time.Second // ADR-126
)

// PG-49(b), AB-05: use a network-wide change so no peer grants or policy are
// needed to reach every subscriber on the same network.
func TestAB05_ControlTransport_ManyStalledSubscribers(t *testing.T) {
	begin := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	h := newEnrollGapHarness(t, "100.64.90.0/24", 3600)
	nodes, recipients := enrollStallNodes(t, ctx, h)
	adm := transport.NewAdmissionController(h.clock.Now)
	registry := transport.NewStreamRegistry(controlproto.MaxControllerStreams, adm)
	views := &stallDNSViews{Repository: h.repo, stalled: recipients}
	hub, err := netmap.NewHubContext(ctx, netmap.HubConfig{Repo: views, Registry: registry, HistoryEpoch: 1, Now: h.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	srv, ln := startABServer(t, transport.ServerConfig{
		Certificates: []tls.Certificate{h.pki.serverCert}, Admission: adm, Registry: registry,
		ChallengeHandler: h.handler, NetmapStreamer: hub, WriteDeadline: stallWriteDeadline,
	})
	controller := stallController{enrollGapHarness: h, server: srv, hub: hub, views: views, streamAddr: ln.Addr().String()}
	base := sampleStallResources()
	t.Logf("before streams: heap=%d goroutines=%d setup=%v", base.heap, base.goroutines, time.Since(begin))
	controller.exercise(t, ctx, nodes, base)

	heapLimit, goroutineLimit := base.heap+(4<<20), base.goroutines+8
	limit, stop := context.WithTimeout(ctx, 3*time.Second)
	defer stop()
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for {
		after := sampleStallResources()
		runtime.KeepAlive(nodes) // Keep the same enrollment fixtures in all three samples.
		s := adm.Snapshot()
		if s.ActiveStreams == 0 && s.StreamJoinTimeout == 0 && after.goroutines <= goroutineLimit && after.heap <= heapLimit {
			t.Logf("after release: heap=%d goroutines=%d active=%d join timeouts=%d", after.heap, after.goroutines, s.ActiveStreams, s.StreamJoinTimeout)
			return
		}
		select {
		case <-tick.C:
		case <-limit.Done():
			t.Fatalf("after release: heap=%d (limit %d) goroutines=%d (limit %d) active=%d join timeouts=%d", after.heap, heapLimit, after.goroutines, goroutineLimit, s.ActiveStreams, s.StreamJoinTimeout)
		}
	}
}

// With no grants or policy, the stalled views differ only by recipient. Read
// their common state once per commit so the burst fits the write timer.
// Initial snapshots and the healthy subscriber always use the full SQLite path.
type stallDNSViews struct {
	store.Repository
	stalled map[store.ID]store.NodeRecord
	current atomic.Pointer[store.NetmapSnapshotInput]
}

func (r *stallDNSViews) ReadNetworkSnapshotForNode(ctx context.Context, network, node store.ID) (*store.NetmapSnapshotInput, error) {
	common := r.current.Load()
	recipient, ok := r.stalled[node]
	if !ok || common == nil || recipient.Node.NetworkID != network {
		return r.Repository.ReadNetworkSnapshotForNode(ctx, network, node)
	}
	in := *common
	in.Recipient = recipient
	// Account for independent DNS payloads in the heap sample, as SQLite would.
	dns := *in.DNS
	dns.SplitRoutes = make([]dnsconf.Route, len(in.DNS.SplitRoutes))
	for i, route := range in.DNS.SplitRoutes {
		servers := make([]string, len(route.Servers))
		for j, server := range route.Servers {
			servers[j] = strings.Clone(server)
		}
		dns.SplitRoutes[i] = dnsconf.Route{Domain: strings.Clone(route.Domain), Servers: servers}
	}
	in.DNS = &dns
	return &in, nil
}

type stallResources struct {
	heap       int64
	goroutines int
}

func sampleStallResources() stallResources {
	// Two collections also clear buffers kept for one GC cycle by sync.Pool.
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return stallResources{int64(m.HeapAlloc), runtime.NumGoroutine()}
}

func enrollStallNodes(t *testing.T, ctx context.Context, h *enrollGapHarness) ([]discoNode, map[store.ID]store.NodeRecord) {
	t.Helper()
	// As in the IPAM fixture, enroll directly to keep setup RPCs out of the sample.
	network := h.netA.NetworkID
	_, key := h.issueKey(t, network, true, time.Hour)
	now := h.clock.Now().Unix()
	nodes := make([]discoNode, stalledClients+1)
	stalled := make(map[store.ID]store.NodeRecord, stalledClients)
	for i := range nodes {
		id := discoIdentity(t)
		pub := id.PublicKeys()
		op := newID(t)
		enrolled, err := h.repo.EnrollNode(ctx, store.EnrollNodeParams{
			NetworkID: network, ClientOpID: op[:], NodeName: fmt.Sprintf("subscriber-%d", i),
			MachinePubKey: pub.Machine, NodePubKey: pub.Node, AllocateIPs: ipam.AllocateLowestFree,
			PresentedToken: []byte(key.WireValue()), Pepper: h.pepRaw, NowUnix: now,
			Audit: auditFor("node.enroll", "node", nil, now),
		})
		if err != nil {
			t.Fatalf("enroll node %d: %v", i, err)
		}
		nodes[i] = discoNode{network, enrolled.Node.Node.NodeID, id}
		if i > 0 {
			stalled[nodes[i].id] = enrolled.Node
		}
	}
	return nodes, stalled
}

type stallController struct {
	*enrollGapHarness
	server     *transport.Server
	hub        *netmap.Hub
	views      *stallDNSViews
	streamAddr string
}

func (h *stallController) exercise(t *testing.T, ctx context.Context, nodes []discoNode, base stallResources) {
	begin := time.Now()
	cc, client := dialABControlClient(t, h.streamAddr, h.pki.caPool, "controller.test")
	defer func() { _ = cc.Close() }()
	healthyCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	healthy, err := client.Connect(healthyCtx)
	if err != nil {
		t.Fatal(err)
	}
	first := subscribeStallNode(t, ctx, nodes[0], func(req *controlv1.AgentMessage) *controlv1.ControllerMessage {
		return discoExchange(t, healthy, req)
	})
	dialer := tls.Dialer{Config: &tls.Config{
		RootCAs: h.pki.caPool, ServerName: "controller.test", MinVersion: tls.VersionTLS13, NextProtos: []string{"h2"},
	}}
	testDeadline, _ := ctx.Deadline()
	stalled := make([]*unreadControlStream, stalledClients)
	for i, node := range nodes[1:] {
		if i%50 == 0 {
			h.clock.Advance(time.Second) // Refill ADR-060 admission, never the write timers.
		}
		conn, err := dialer.DialContext(ctx, "tcp", h.streamAddr)
		if err != nil {
			t.Fatalf("TLS client %d: %v", i, err)
		}
		defer func() { _ = conn.Close() }()
		discoOK(t, conn.SetDeadline(testDeadline))
		c := openUnreadControlStream(t, conn)
		subscribeStallNode(t, ctx, node, c.exchange)
		stalled[i] = c
	}
	checkLive := func() {
		t.Helper()
		s := h.server.Admission().Snapshot()
		if s.ActiveStreams != len(nodes) || s.ProofVerifyAccepted != uint64(len(nodes)) || s.StreamReplaced != 0 || s.QueueOverflowClosed+s.WriteDeadlineClosed != 0 {
			t.Fatalf("want %d live authenticated streams: active=%d proofs=%d replaced=%d overflow=%d write timeouts=%d", len(nodes), s.ActiveStreams, s.ProofVerifyAccepted, s.StreamReplaced, s.QueueOverflowClosed, s.WriteDeadlineClosed)
		}
	}
	checkLive()
	t.Logf("%d authenticated subscriptions in %v", len(nodes), time.Since(begin))
	seq := first.GetSeq()
	var worst time.Duration
	receive := func(committed time.Time) *controlv1.NetmapDelta {
		t.Helper()
		timer := time.AfterFunc(time.Until(committed.Add(stallFanoutLimit)), cancel)
		defer timer.Stop()
		common, err := h.repo.ReadNetworkSnapshotForNode(healthyCtx, nodes[1].network, nodes[1].id)
		discoOK(t, err)
		if common.DNS == nil || common.PolicyActive || len(common.Peers) != 0 {
			t.Fatal("expected DNS-only views without peer grants")
		}
		h.views.current.Store(common)
		if err := h.hub.PollOnce(healthyCtx); err != nil {
			t.Fatalf("poll for seq %d after %v: %v", seq+1, time.Since(committed), err)
		}
		msg, err := healthy.Recv()
		delay := time.Since(committed)
		env := msg.GetNetmap()
		if err != nil || delay > stallFanoutLimit || env.GetBaseSeq() != seq || env.GetSeq() != seq+1 || env.GetDelta() == nil {
			t.Fatalf("healthy seq %d: got base=%d seq=%d after %v (limit %v): %v", seq+1, env.GetBaseSeq(), env.GetSeq(), delay, stallFanoutLimit, err)
		}
		if env.GetHistoryEpoch() != first.GetHistoryEpoch() || env.GetNetworkId() != first.GetNetworkId() || env.GetRecipientNodeId() != first.GetRecipientNodeId() {
			t.Fatalf("healthy seq %d changed network, recipient or history", seq+1)
		}
		worst = max(worst, delay)
		seq++
		return env.GetDelta()
	}
	network := h.netA.NetworkID
	publish := func(round int) {
		t.Helper()
		// Long labels cross the window without making DNS validation the bottleneck.
		routes := make([]dnsconf.Route, 10)
		suffix := strings.Repeat(strings.Repeat("a", dnsconf.MaxLabelBytes)+".", 3) + "example"
		for i := range routes {
			routes[i] = dnsconf.Route{Domain: fmt.Sprintf("r%02d-%02d.%s", round, i, suffix), Servers: []string{"192.0.2.1:53"}}
		}
		now := h.clock.Now().Unix()
		_, err := h.repo.PutNetworkDNS(ctx, store.PutNetworkDNSParams{
			NetworkID: network, Enabled: true, SplitRoutes: routes,
			NowUnix: now, Audit: auditFor(store.AuditActionNetworkDNSUpdate, "network", &network, now),
		})
		if err != nil {
			t.Fatal(err)
		}
		delta := receive(time.Now())
		got := delta.GetDnsConfigUpdate().GetSplitRoutes()
		if len(got) != len(routes) || proto.Size(delta) <= stalledWindow {
			t.Fatalf("change %d: healthy routes=%d delta=%d bytes, window=%d", round, len(got), proto.Size(delta), stalledWindow)
		}
		for i, route := range routes {
			if got[i].GetDomain() != route.Domain || len(got[i].GetServers()) != 1 || got[i].GetServers()[0] != route.Servers[0] {
				t.Fatalf("healthy client missed change %d at route %d", round, i)
			}
		}
	}

	// One write exhausts the HTTP/2 window. The next waits behind it in grpc-go.
	start := time.Now()
	const full = 2 + controlproto.MaxSubscriberQueueEntries
	for i := 1; i <= full; i++ {
		publish(i)
	}
	checkLive()
	committed := h.renameHealthy(t, ctx, nodes[0])
	checkLive()
	if receive(committed).GetSelfUpdate().GetNodeName() != "healthy" {
		t.Fatal("healthy client missed committed rename")
	}
	loaded := sampleStallResources()
	checkLive()
	// ADR-046: allow one queue for payloads, one for decoded objects and one
	// for the in-flight write, TLS, HTTP/2 and the in-process client per node.
	const ceiling = 3 * controlproto.MaxSubscriberQueueBytes * stalledClients
	growth := loaded.heap - base.heap
	t.Logf("%d stalled: heap=%d growth=%d bytes/client=%d ceiling=%d goroutines=%d elapsed=%v", len(stalled), loaded.heap, growth, growth/stalledClients, ceiling, loaded.goroutines, time.Since(start))
	if growth > ceiling {
		t.Errorf("stalled heap growth %d exceeds %d", growth, ceiling)
	}
	overflow := time.Now()
	publish(full + 1)
	h.expectStallTeardown(t, ctx, nodes[1:], stalled, start, overflow)
	publish(full + 2)
	t.Logf("healthy changes=%d max commit-to-receipt=%v (limit %v)", seq-1, worst, stallFanoutLimit)
}

func (h *stallController) expectStallTeardown(t *testing.T, ctx context.Context, nodes []discoNode, stalled []*unreadControlStream, start, overflow time.Time) {
	t.Helper()
	// Check server-side release before reading a single byte from any stalled client.
	limit, cancel := context.WithDeadline(ctx, start.Add(stallWriteDeadline))
	defer cancel()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	s := h.server.Admission().Snapshot()
	for s.ActiveStreams > 1 && limit.Err() == nil {
		select {
		case <-tick.C:
		case <-limit.Done():
		}
		s = h.server.Admission().Snapshot()
	}
	if s.ActiveStreams != 1 || s.QueueOverflowClosed != stalledClients || s.WriteDeadlineClosed != 0 || s.StreamJoinTimeout != 0 {
		t.Fatalf("after %v (limit %v): active=%d overflow=%d write timeouts=%d join timeouts=%d", time.Since(start), stallWriteDeadline, s.ActiveStreams, s.QueueOverflowClosed, s.WriteDeadlineClosed, s.StreamJoinTimeout)
	}
	var lastRelease time.Duration
	for i, node := range nodes {
		live, end := h.server.Registry().NodeSeen(node.id.String())
		if live || end.Before(overflow) || end.Sub(start) > stallWriteDeadline {
			t.Fatalf("stalled stream %d: live=%t ended after %v (overflow at %v, limit %v)", i, live, end.Sub(start), overflow.Sub(start), stallWriteDeadline)
		}
		lastRelease = max(lastRelease, end.Sub(start))
	}
	// A stream that overflowed is reset within one more write deadline.
	deadline := time.Now().Add(controlproto.StreamWriteDeadline)
	if testDeadline, ok := ctx.Deadline(); ok && testDeadline.Before(deadline) {
		deadline = testDeadline
	}
	for i, c := range stalled {
		c.expectReset(t, i, deadline)
	}
	if time.Now().After(deadline) {
		t.Fatalf("HTTP/2 resets came %v too late", time.Since(deadline))
	}
	t.Logf("%d queue overflows: last stream unbound by %v, all HTTP/2 resets by %v", s.QueueOverflowClosed, lastRelease, time.Since(start))
}

func (h *stallController) renameHealthy(t *testing.T, ctx context.Context, node discoNode) time.Time {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, stallWriteDeadline)
	defer cancel()
	opts := adminTestOpts(0)
	opts.Now = h.clock.Now
	args := []string{"admin", "node", "rename", node.id.String(), "--db", h.dbPath, "--network", h.netA.Name, "--name", "healthy"}
	begin := time.Now()
	code := admin.RunWithOptions(ctx, args, io.Discard, io.Discard, "test", opts)
	committed := time.Now()
	row, err := h.repo.GetNode(ctx, node.network, node.id)
	if code != admin.ExitOK || err != nil || row.Node.Name != "healthy" || committed.Sub(begin) > stallWriteDeadline {
		t.Fatalf("admin rename: exit=%d readback=%v elapsed=%v (limit %v)", code, err, committed.Sub(begin), stallWriteDeadline)
	}
	t.Logf("admin rename committed in %v with %d stalled streams", committed.Sub(begin), stalledClients)
	return committed
}

func subscribeStallNode(t *testing.T, ctx context.Context, node discoNode, exchange func(*controlv1.AgentMessage) *controlv1.ControllerMessage) *controlv1.NetmapEnvelope {
	t.Helper()
	ver := controlproto.ProtocolVersion{Major: 1, Minor: controlproto.DNSMinor}
	hello := exchange(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_Hello{Hello: &controlv1.VersionHelloRequest{
		MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: ver.Minor, MaximumMinor: ver.Minor,
	}}})
	if hello.GetHello().GetSelectedMinor() != ver.Minor {
		t.Fatal("missing DNS protocol version")
	}
	auth := node.auth(t)
	req, err := auth.PrepareChallenge(ctx, ver)
	discoOK(t, err)
	ch := exchange(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_ChallengeRequest{ChallengeRequest: req}})
	proof, err := auth.SignChallenge(ctx, ver, ch.GetChallenge())
	discoOK(t, err)
	discoOK(t, auth.OnAuthenticated(ctx, exchange(proof)))
	msg := exchange(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_NetmapRequest{NetmapRequest: &controlv1.SubscribeNetmapRequest{
		ProtocolMajor: ver.Major, ProtocolMinor: ver.Minor,
	}}})
	env := msg.GetNetmap()
	if env.GetSeq() != 1 || env.GetSnapshot() == nil || env.GetRecipientNodeId() != node.id.String() || env.GetNetworkId() != node.network.String() {
		t.Fatal("missing bound initial snapshot")
	}
	return env
}

// Reading a reset through grpc.Recv would reopen the window. Use the HTTP/2
// framer to verify the exact DATA budget and reset without giving back credit.
type unreadControlStream struct {
	t      *testing.T
	conn   net.Conn
	frames *http2.Framer
	data   int
}

func openUnreadControlStream(t *testing.T, conn net.Conn) *unreadControlStream {
	t.Helper()
	_, err := io.WriteString(conn, http2.ClientPreface)
	discoOK(t, err)
	f := http2.NewFramer(conn, conn)
	f.SetMaxReadFrameSize(16 << 10)
	discoOK(t, f.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: stalledWindow}))
	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	for _, field := range []hpack.HeaderField{
		{Name: ":method", Value: "POST"}, {Name: ":scheme", Value: "https"},
		{Name: ":path", Value: controlv1.ControlService_Connect_FullMethodName}, {Name: ":authority", Value: "controller.test"},
		{Name: "content-type", Value: "application/grpc"}, {Name: "te", Value: "trailers"},
	} {
		discoOK(t, enc.WriteField(field))
	}
	discoOK(t, f.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block.Bytes(), EndHeaders: true}))
	return &unreadControlStream{t: t, conn: conn, frames: f}
}

func (c *unreadControlStream) exchange(req *controlv1.AgentMessage) *controlv1.ControllerMessage {
	t := c.t
	t.Helper()
	b, err := proto.Marshal(req)
	discoOK(t, err)
	header := binary.BigEndian.AppendUint32([]byte{0}, uint32(len(b)))
	discoOK(t, c.frames.WriteData(1, false, append(header, b...)))
	var data []byte
	for {
		frame, err := c.frames.ReadFrame()
		discoOK(t, err)
		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				discoOK(t, c.frames.WriteSettingsAck())
			}
		case *http2.DataFrame:
			c.data += len(f.Data())
			if c.data >= stalledWindow {
				t.Fatalf("window exhausted before first snapshot: %d bytes", c.data)
			}
			data = append(data, f.Data()...)
			if len(data) >= 5 && len(data)-5 == int(binary.BigEndian.Uint32(data[1:5])) {
				msg := new(controlv1.ControllerMessage)
				discoOK(t, proto.Unmarshal(data[5:], msg))
				return msg
			}
		}
		if frame.Header().Type == http2.FrameRSTStream || (frame.Header().StreamID == 1 && frame.Header().Flags.Has(http2.FlagDataEndStream)) {
			t.Fatalf("stream ended before first snapshot: %v", frame.Header())
		}
	}
}

func (c *unreadControlStream) expectReset(t *testing.T, i int, deadline time.Time) {
	t.Helper()
	discoOK(t, c.conn.SetReadDeadline(deadline))
	for {
		frame, err := c.frames.ReadFrame()
		if err != nil {
			t.Fatalf("stream %d: no server reset after %d bytes: %v", i, c.data, err)
		}
		switch f := frame.(type) {
		case *http2.DataFrame:
			c.data += len(f.Data())
		case *http2.RSTStreamFrame:
			if f.StreamID != 1 || c.data != stalledWindow {
				t.Fatalf("stream %d: reset on %d after %d bytes, want full %d-byte window", i, f.StreamID, c.data, stalledWindow)
			}
			return
		}
	}
}
