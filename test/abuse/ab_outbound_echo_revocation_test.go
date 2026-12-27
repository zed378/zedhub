package abuse

import (
	"context"
	"crypto/tls"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/adapters"
	"github.com/zed378/zedhub/internal/agent/admission"
	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/daemon"
	"github.com/zed378/zedhub/internal/agent/install"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/agent/ping"
	"github.com/zed378/zedhub/internal/agent/state"
	"github.com/zed378/zedhub/internal/controller/netmap"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/transport"
)

func TestAB11_AB12_RevokeOutboundEchoKeepsInboundPeer(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	h := newEnrollGapHarness(t, "100.64.129.0/24", 3600)
	h.clock.Advance(time.Since(h.clock.Now()))
	network := h.netA.NetworkID
	enroll := func(op byte) (*keys.Identity, store.ID) {
		t.Helper()
		id, err := keys.Generate()
		if err != nil {
			t.Fatal(err)
		}
		_, key := h.issueKey(t, network, false, time.Hour)
		self, err := h.enrollRPC(t, id, network, key, []byte{129, op})
		if err != nil {
			t.Fatal(err)
		}
		node, err := store.ParseID(self.GetNodeId())
		if err != nil {
			t.Fatal(err)
		}
		return id, node
	}
	id, a := enroll(1)
	_, b := enroll(2)
	now := h.clock.Now().Unix()
	createNetmapTestGrant(t, h.repo, network, a, b, now)
	createNetmapTestGrant(t, h.repo, network, b, a, now)
	hub, err := netmap.NewHub(netmap.HubConfig{Repo: h.repo, HistoryEpoch: 129, Now: h.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	_, ln := startABServer(t, transport.ServerConfig{
		Certificates: []tls.Certificate{h.pki.serverCert}, ChallengeHandler: h.handler, NetmapStreamer: hub,
	})
	client := dialControlRawConn(t, ln.Addr().String(), h.pki)
	stream := recoverySubscribe(t, ctx, client, id, network, a)
	f := &removalFilter{}
	d := &removalDevice{filter: f}
	pub := id.PublicKeys()
	const origin = "https://controller.test"
	w, err := daemon.Compose(daemon.Inputs{
		Identity: id, ControllerID: "controller.test",
		Transport: control.ClientConfig{ControllerURL: origin, RootCAs: h.pki.caPool},
		Installation: install.Config{
			Local:            admission.LocalIdentity{NetworkID: network.String(), NodeID: a.String(), NodePublicKey: pub.Node},
			ControllerOrigin: origin, Enrolled: true, ListenPort: 51820, Filter: f, Dataplane: d,
			StateStore: &abRuntimeStore{rec: &state.Record{
				NetworkID: network.String(), RecipientNodeID: a.String(), ControllerOrigin: origin,
				MachinePublicKey: pub.Machine, NodePublicKey: pub.Node,
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Installer.Start(ctx, pub.Machine); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 2*time.Second)
		defer stop()
		if err := w.Installer.Down(cleanup); err != nil {
			t.Error(err)
		}
	}()
	views, err := adapters.NewViews(ctx)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := adapters.New(adapters.Config{NodeID: a.String(), NetworkID: network.String(), Runtime: adapterRuntime{}, Installed: views})
	if err != nil {
		t.Fatal(err)
	}
	deadline, _ := ctx.Deadline()
	apply := func(outbound bool) {
		t.Helper()
		env := receiveDeltaReconnectEnvelope(t, stream)
		if !outbound && env.GetDelta() == nil {
			t.Fatal("expected a live revocation delta")
		}
		if err := w.Receiver.HandleNetmap(ctx, env); err != nil {
			t.Fatal(err)
		}
		if !f.isOpen() || len(d.routes) != 2 || len(d.spec.Peers) != 1 {
			t.Fatal("reciprocal peer lost its dual-stack attachment")
		}
		if err := views.Publish(adapters.InstalledView{
			Installation: w.Installer.Status(), Netmap: w.Receiver.Status(), Peers: w.Receiver.AuthorizedPeers(), Deadline: deadline,
		}); err != nil {
			t.Fatal(err)
		}
		peer, ok, err := auth.ResolvePeer(ctx, b.String())
		if err != nil || !ok || (len(peer.EchoAddresses) != 0) != outbound {
			t.Fatalf("peer visibility or initiation permission wrong with outbound=%v", outbound)
		}
	}
	apply(true)
	peer := w.Receiver.AuthorizedPeers()[0]
	var scopes []context.Context
	for _, addr := range peer.Addresses {
		scope, err := auth.ProbeContext(ctx, addr)
		if err != nil {
			t.Fatal(err)
		}
		scopes = append(scopes, scope)
	}
	initial := f.script
	f.live = true
	if err := h.repo.DeleteEchoGrant(ctx, store.DeleteEchoGrantParams{
		NetworkID: network, SourceNodeID: a, DestNodeID: b, NowUnix: now + 1,
		Audit: store.AuditInput{Actor: "test", Action: "grant.delete", TargetType: "echo_grant", Outcome: "success", MetadataJSON: "{}", OccurredAt: now + 1},
	}); err != nil {
		t.Fatal(err)
	}
	if err := hub.PollOnce(ctx); err != nil {
		t.Fatal(err)
	}
	apply(false)
	for i, addr := range peer.Addresses {
		select {
		case <-scopes[i].Done():
			if ctx.Err() != nil {
				t.Fatal(ctx.Err())
			}
		case <-time.After(time.Second):
			t.Fatal("previous probe authorization survived revocation")
		}
		if _, err := auth.ProbeContext(ctx, addr); !errors.Is(err, ping.ErrProbeUnauthorized) {
			t.Fatalf("new probe after revocation: %v", err)
		}
	}
	for suffix, family := range map[string]ping.Family{"4": ping.IPv4, "6": ping.IPv6} {
		target, err := ping.SelectTarget(peer.Addresses, family)
		if err != nil || !slices.Contains(d.routes, netip.PrefixFrom(target, target.BitLen())) {
			t.Fatalf("missing reciprocal IPv%s host route", suffix)
		}
		var local netip.Addr
		for _, p := range w.Installer.Status().OwnAddresses {
			if p.Addr().Is4() == target.Is4() {
				local = p.Addr()
			}
		}
		const add = "add element inet zhlab-removal grant_"
		in := add + "in" + suffix + " { " + target.String() + " . " + local.String() + " }\n"
		out := add + "out" + suffix + " { " + local.String() + " . " + target.String() + " }\n"
		if !strings.Contains(initial, in) || !strings.Contains(initial, out) {
			t.Errorf("initial IPv%s filter lacks mutual grants", suffix)
		}
		if !strings.Contains(f.script, in) || strings.Contains(f.script, add+"out"+suffix) {
			t.Errorf("IPv%s filter did not retain only the inbound grant", suffix)
		}
		for _, set := range []string{"grant_out", "live"} {
			if !strings.Contains(f.script, "flush set inet zhlab-removal "+set+suffix+"\n") {
				t.Errorf("revocation did not flush %s%s", set, suffix)
			}
		}
	}
}
