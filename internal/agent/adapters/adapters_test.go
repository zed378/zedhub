package adapters_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/adapters"
	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/install"
	"github.com/zed378/zedhub/internal/agent/lifecycle"
	"github.com/zed378/zedhub/internal/agent/localapi"
	"github.com/zed378/zedhub/internal/agent/netmap"
	"github.com/zed378/zedhub/internal/agent/ping"
	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
	"github.com/zed378/zedhub/internal/agent/wg"
)

const nodeID = "11111111-1111-4111-8111-111111111111"
const networkID = "22222222-2222-4222-8222-222222222222"
const peerID = "33333333-3333-4333-8333-333333333333"

type runtimeSource struct{ state agentruntime.RuntimeStatus }

func (s *runtimeSource) Snapshot() agentruntime.RuntimeStatus { return s.state }

func TestADR143_StatusAbandoningAndDown(t *testing.T) {
	a, _, r, _, _ := fixture(t)
	r.state = agentruntime.RuntimeStatus{Abandoning: true}
	st, err := a.Status(t.Context())
	if err != nil || st.State != "abandoning" || !st.Abandoning || st.GateOpen || st.ControllerConnected || len(st.Peers) != 0 {
		t.Fatalf("abandoning: %+v, %v", st, err)
	}
	r.state = agentruntime.RuntimeStatus{}
	st, err = a.Status(t.Context())
	if err != nil || st.State != "down" || st.Abandoning {
		t.Fatalf("completed: %+v, %v", st, err)
	}
}

type controlSource struct{ state control.ClientState }

func (s *controlSource) Status() control.ClientStatus { return control.ClientStatus{State: s.state} }

type handshakeSource struct {
	values wg.Handshakes
	before func()
	err    error
}

func (s *handshakeSource) PeerHandshakes(context.Context) (wg.Handshakes, error) {
	if s.before != nil {
		s.before()
	}
	return s.values, s.err
}

func installed() adapters.InstalledView {
	return adapters.InstalledView{
		Deadline:     time.Now().Add(time.Hour),
		Installation: install.Status{Started: true, GateOpen: true, HasActiveSessionSnapshot: true, ActiveEpoch: 1, ActiveSeq: 2, ActivePolicyRevision: 3, OwnAddresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")}, LeaseExpiresUnixS: 2000000000},
		Netmap:       netmap.StatusSnapshot{HasInstalled: true, HistoryEpoch: 1, Seq: 2, PolicyRevision: 3, LeaseExpiresUnixS: 2000000000},
		Peers:        []netmap.AuthorizedPeer{{NodeID: peerID, NodePublicKey: [32]byte{7}, Addresses: []netip.Addr{netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr("fd00::2")}, EchoAddresses: []netip.Addr{netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr("fd00::2")}, MayInitiateEcho: true, LeaseExpiresUnixS: 2000000000}},
	}
}

func fixture(t *testing.T) (*adapters.Adapter, *adapters.Views, *runtimeSource, *controlSource, *handshakeSource) {
	t.Helper()
	views, err := adapters.NewViews(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	r := &runtimeSource{agentruntime.RuntimeStatus{Running: true}}
	c := &controlSource{control.StateConnected}
	h := &handshakeSource{values: wg.Handshakes{[32]byte{7}: time.Unix(1700000000, 0), [32]byte{9}: time.Unix(1700000001, 0)}}
	a, err := adapters.New(adapters.Config{NodeID: nodeID, NetworkID: networkID, Runtime: r, Control: c, Installed: views, Handshakes: h})
	if err != nil {
		t.Fatal(err)
	}
	if err := views.Publish(installed()); err != nil {
		t.Fatal(err)
	}
	return a, views, r, c, h
}

func TestStatusJoinsOnlyInstalledPeersAndCopies(t *testing.T) {
	a, views, _, c, h := fixture(t)
	c.state = control.StateBackoff
	st, err := a.Status(t.Context())
	if err != nil || !st.GateOpen || st.ControllerConnected || st.State != "offline-lease" || len(st.Addresses) != 1 || st.Addresses[0] != "100.64.0.1/32" || len(st.Peers) != 1 || st.Peers[0].NodeID != peerID || st.Peers[0].LastHandshake != 1700000000 {
		t.Fatalf("status: %+v, %v", st, err)
	}
	st.Peers[0].Addresses[0] = "192.0.2.1"
	peer, ok, err := a.ResolvePeer(t.Context(), "100.64.0.2")
	if err != nil || !ok || peer.NodeID != peerID {
		t.Fatalf("peer: %+v, %v, %v", peer, ok, err)
	}
	peer.Addresses[0] = netip.MustParseAddr("192.0.2.1")
	st, err = a.Status(t.Context())
	if err != nil || st.Peers[0].Addresses[0] != "100.64.0.2" {
		t.Fatalf("aliased status: %+v, %v", st, err)
	}
	h.values = nil
	st, err = a.Status(t.Context())
	if err != nil || st.Peers[0].LastHandshake != 0 {
		t.Fatalf("missing handshake: %+v, %v", st, err)
	}
	h.before = views.Detach
	st, err = a.Status(t.Context())
	if err != nil || st.GateOpen || len(st.Peers) != 0 {
		t.Fatalf("stale handshake join: %+v, %v", st, err)
	}
}

func TestDirectorySelectorsAndExplicitPermission(t *testing.T) {
	a, views, _, _, _ := fixture(t)
	for _, selector := range []string{peerID, "100.64.0.2", "fd00::2"} {
		p, ok, err := a.ResolvePeer(t.Context(), selector)
		if err != nil || !ok || !p.Active || !slices.Equal(p.EchoAddresses, p.Addresses) {
			t.Fatalf("selector %q: %+v, %v, %v", selector, p, ok, err)
		}
	}
	for _, selector := range []string{"peer-name", nodeID, "192.0.2.1", "100.64.0.2/32", "::ffff:100.64.0.2", "fd00::2%eth0", ""} {
		_, ok, err := a.ResolvePeer(t.Context(), selector)
		if err != nil || ok {
			t.Fatalf("unexpected selector %q: %v, %v", selector, ok, err)
		}
	}
	v := installed()
	v.Peers[0].MayInitiateEcho, v.Peers[0].EchoAddresses = false, nil
	if err := views.Publish(v); err != nil {
		t.Fatal(err)
	}
	p, ok, err := a.ResolvePeer(t.Context(), peerID)
	if err != nil || !ok || len(p.EchoAddresses) != 0 {
		t.Fatalf("reciprocal view: %+v, %v, %v", p, ok, err)
	}
	if _, err := a.ProbeContext(t.Context(), v.Peers[0].Addresses[0]); !errors.Is(err, ping.ErrProbeUnauthorized) {
		t.Fatalf("reverse grant: %v", err)
	}
}

func TestAB11EchoAddressesAreScopedAndCopied(t *testing.T) {
	a, views, _, _, _ := fixture(t)
	v := installed()
	v4, v6 := v.Peers[0].Addresses[0], v.Peers[0].Addresses[1]
	v.Peers[0].MayInitiateEcho, v.Peers[0].EchoAddresses = false, nil
	v.Peers[0].EchoAddresses = []netip.Addr{v6}
	if err := views.Publish(v); err != nil {
		t.Fatal(err)
	}
	v.Peers[0].EchoAddresses[0] = v4
	copyView, _ := views.Installed()
	if !slices.Equal(copyView.Peers[0].EchoAddresses, []netip.Addr{v6}) {
		t.Fatal("published authority aliases the caller")
	}
	copyView.Peers[0].EchoAddresses[0] = v4
	for _, selector := range []string{peerID, v6.String(), v4.String()} {
		peer, ok, err := a.ResolvePeer(t.Context(), selector)
		if err != nil || !ok {
			t.Fatal("visible peer not resolved")
		}
		if selector == v4.String() {
			if len(peer.EchoAddresses) != 0 {
				t.Fatal("explicit selector redirected permission")
			}
			continue
		}
		if !slices.Equal(peer.EchoAddresses, []netip.Addr{v6}) {
			t.Fatal("lookup lost single-family permission")
		}
		peer.EchoAddresses[0] = v4
	}
	if _, err := a.ProbeContext(t.Context(), v4); !errors.Is(err, ping.ErrProbeUnauthorized) {
		t.Fatal("unauthorized family reached probe")
	}
	if _, err := a.ProbeContext(t.Context(), v6); err != nil {
		t.Fatal("authorized family denied")
	}
	v.Peers[0].EchoAddresses = []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	if !errors.Is(views.Publish(v), adapters.ErrInvalidView) {
		t.Fatal("unassigned echo address accepted")
	}
}

func TestProbeValidityAndInvalidation(t *testing.T) {
	for _, event := range []string{"replace", "down", "detach", "reject"} {
		t.Run(event, func(t *testing.T) {
			a, views, _, c, _ := fixture(t)
			request, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			probe, err := a.ProbeContext(request, netip.MustParseAddr("100.64.0.2"))
			if err != nil {
				t.Fatal(err)
			}
			deadline, ok := probe.Deadline()
			requested, _ := request.Deadline()
			if !ok || deadline.After(requested) {
				t.Fatal("probe outlives request")
			}
			c.state = control.StateDisconnected
			if probe.Err() != nil {
				t.Fatal("controller outage canceled valid authority")
			}
			switch event {
			case "replace":
				if err := views.Publish(installed()); err != nil {
					t.Fatal(err)
				}
			case "down":
				views.CancelProbes()
			case "detach":
				views.Detach()
			case "reject":
				v := installed()
				v.Installation.GateOpen = false
				if views.Publish(v) == nil {
					t.Fatal("closed view published")
				}
			}
			select {
			case <-probe.Done():
			case <-time.After(time.Second):
				t.Fatal("probe survived invalidation")
			}
		})
	}
}

func TestLeaseAndKeyCutoffBoundProbe(t *testing.T) {
	a, views, _, _, _ := fixture(t)
	v := installed()
	v.Deadline = time.Now().Add(500 * time.Millisecond)
	if err := views.Publish(v); err != nil {
		t.Fatal(err)
	}
	probe, err := a.ProbeContext(t.Context(), netip.MustParseAddr("fd00::2"))
	if err != nil {
		t.Fatal(err)
	}
	d, ok := probe.Deadline()
	if !ok || !d.Equal(v.Deadline) {
		t.Fatal("deadline not effective installed cutoff")
	}
	select {
	case <-probe.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("probe outlived cutoff")
	}
	st, err := a.Status(t.Context())
	if err != nil || st.GateOpen || len(st.Peers) != 0 {
		t.Fatalf("expired status: %+v, %v", st, err)
	}
	if _, err := a.ProbeContext(t.Context(), netip.MustParseAddr("fd00::2")); !errors.Is(err, ping.ErrProbeUnauthorized) {
		t.Fatal(err)
	}
}

func FuzzResolvePeerSelector(f *testing.F) {
	for _, seed := range []string{peerID, "100.64.0.2", "fd00::2", "fd00::2%eth0", "peer-name", ""} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, selector string) {
		a, _, _, _, _ := fixture(t)
		peer, found, err := a.ResolvePeer(t.Context(), selector)
		if err != nil {
			t.Fatal(err)
		}
		// ADR-116: check both successful lookup and visibility rejection.
		wantFound := selector == peerID || selectorMatches(selector)
		if found != wantFound || found && peer.NodeID != peerID {
			t.Fatalf("selector lookup: found=%v want=%v node=%q", found, wantFound, peer.NodeID)
		}
	})
}

func selectorMatches(selector string) bool {
	addr, err := netip.ParseAddr(selector)
	return err == nil && (addr == netip.MustParseAddr("100.64.0.2") || addr == netip.MustParseAddr("fd00::2"))
}

func TestBadPublicationClearsPreviousAuthority(t *testing.T) {
	for _, mutation := range []func(*adapters.InstalledView){
		func(v *adapters.InstalledView) { v.Installation.ActiveSeq++ },
		func(v *adapters.InstalledView) { v.Installation.IsolationFailed = true },
		func(v *adapters.InstalledView) { v.Netmap.LeaseExpired = true },
		func(v *adapters.InstalledView) { v.Deadline = time.Time{} },
		func(v *adapters.InstalledView) { v.Peers = append(v.Peers, v.Peers[0]) },
		func(v *adapters.InstalledView) {
			v.Installation.OwnAddresses = append(v.Installation.OwnAddresses, v.Installation.OwnAddresses[0])
		},
		func(v *adapters.InstalledView) {
			v.Installation.OwnAddresses = append(v.Installation.OwnAddresses, netip.PrefixFrom(v.Peers[0].Addresses[0], 32))
		},
	} {
		a, views, _, _, _ := fixture(t)
		v := installed()
		mutation(&v)
		if views.Publish(v) == nil {
			t.Fatal("invalid publication accepted")
		}
		if _, ok, err := a.ResolvePeer(t.Context(), peerID); ok || err != nil {
			t.Fatalf("old peer survived: %v, %v", ok, err)
		}
	}
}

func TestSanitizedDependencyFailureAndDown(t *testing.T) {
	a, _, r, _, h := fixture(t)
	h.err = errors.New("private dependency detail")
	if _, err := a.Status(t.Context()); err == nil || err.Error() == h.err.Error() {
		t.Fatalf("raw diagnostic error: %v", err)
	}
	r.state = agentruntime.RuntimeStatus{}
	st, err := a.Status(t.Context())
	if err != nil || st.State != "down" || st.GateOpen || len(st.Peers) != 0 {
		t.Fatalf("down: %+v, %v", st, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := a.ResolvePeer(ctx, peerID); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
}

func TestConfigValidationAndUnenrolledFailClosed(t *testing.T) {
	views, err := adapters.NewViews(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	r := &runtimeSource{agentruntime.RuntimeStatus{Running: true, ControllerConnected: true}}
	for _, cfg := range []adapters.Config{
		{},
		{Runtime: r},
		{Installed: views},
		{NodeID: nodeID, Runtime: r, Installed: views},
		{NetworkID: networkID, Runtime: r, Installed: views},
		{NodeID: "not-a-uuid", NetworkID: networkID, Runtime: r, Installed: views},
		{NodeID: nodeID, NetworkID: "not-a-uuid", Runtime: r, Installed: views},
	} {
		if _, err := adapters.New(cfg); !errors.Is(err, adapters.ErrUnavailable) {
			t.Fatalf("expected ErrUnavailable for %+v, got %v", cfg, err)
		}
	}

	unenrolled, err := adapters.New(adapters.Config{Runtime: r, Installed: views})
	if err != nil {
		t.Fatal(err)
	}
	if err := views.Publish(installed()); err != nil {
		t.Fatal(err)
	}
	st, err := unenrolled.Status(t.Context())
	if err != nil || st.State != "connecting" || st.GateOpen || len(st.Peers) != 0 || !st.ControllerConnected {
		t.Fatalf("unenrolled status: %+v, %v", st, err)
	}
	if _, ok, err := unenrolled.ResolvePeer(t.Context(), peerID); ok || err != nil {
		t.Fatalf("unenrolled resolve: %v, %v", ok, err)
	}
	if _, err := unenrolled.ProbeContext(t.Context(), netip.MustParseAddr("100.64.0.2")); !errors.Is(err, ping.ErrProbeUnauthorized) {
		t.Fatalf("unenrolled probe: %v", err)
	}
}

func TestStoppingDuringHandshakeAndSelfPeerRejected(t *testing.T) {
	a, views, r, _, h := fixture(t)
	h.before = func() { r.state.Stopping = true }
	st, err := a.Status(t.Context())
	if err != nil || st.State != "down" || st.GateOpen || st.ControllerConnected || len(st.Peers) != 0 {
		t.Fatalf("stopping status disclosed active view: %+v, %v", st, err)
	}

	r.state.Stopping = false
	v := installed()
	v.Peers[0].NodeID = nodeID
	if err := views.Publish(v); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := a.ResolvePeer(t.Context(), nodeID); ok || err != nil {
		t.Fatalf("self node ID resolved as peer: %v, %v", ok, err)
	}
	if _, err := a.ProbeContext(t.Context(), v.Peers[0].Addresses[0]); !errors.Is(err, ping.ErrProbeUnauthorized) {
		t.Fatalf("self node ID authorized probe: %v", err)
	}
}

func TestLifecycleAndPingAdapterWiring(t *testing.T) {
	a, views, _, _, _ := fixture(t)
	pinger, err := ping.NewAdapter(t.Context(), func() string { return "zhlab0" }, a)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := lifecycle.New(lifecycle.Dependencies{Status: a, Peers: a, Pinger: pinger})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := handler.Handle(t.Context(), localapi.Request{
		Version: localapi.ProtocolVersion,
		Method:  "status",
		Payload: json.RawMessage(`{}`),
	})
	if err != nil || !resp.OK {
		t.Fatalf("status handle failed: %+v, %v", resp, err)
	}
	var st lifecycle.Status
	if err := json.Unmarshal(resp.Payload, &st); err != nil {
		t.Fatal(err)
	}
	if st.State != "connected" || !st.GateOpen || len(st.Peers) != 1 {
		t.Fatalf("unexpected lifecycle status: %+v", st)
	}

	resp, err = handler.Handle(t.Context(), localapi.Request{
		Version: localapi.ProtocolVersion,
		Method:  "ping",
		Payload: json.RawMessage(`{"target":"peer-name"}`),
	})
	if err != nil || resp.OK || resp.Error == nil || resp.Error.Code != "PEER_NOT_FOUND" {
		t.Fatalf("name selector should be rejected (PG-39): %+v, %v", resp, err)
	}

	v := installed()
	v.Peers[0].MayInitiateEcho, v.Peers[0].EchoAddresses = false, nil
	if err := views.Publish(v); err != nil {
		t.Fatal(err)
	}
	resp, err = handler.Handle(t.Context(), localapi.Request{
		Version: localapi.ProtocolVersion,
		Method:  "ping",
		Payload: json.RawMessage(`{"target":"100.64.0.2"}`),
	})
	if err != nil || resp.OK || resp.Error == nil || resp.Error.Code != "POLICY_DENIED" {
		t.Fatalf("expected POLICY_DENIED for non-initiating peer: %+v, %v", resp, err)
	}

	views.Detach()
	resp, err = handler.Handle(t.Context(), localapi.Request{
		Version: localapi.ProtocolVersion,
		Method:  "ping",
		Payload: json.RawMessage(`{"target":"100.64.0.2"}`),
	})
	if err != nil || resp.OK || resp.Error == nil || resp.Error.Code != "GATE_CLOSED" {
		t.Fatalf("expected GATE_CLOSED after detach: %+v, %v", resp, err)
	}
}

func TestADR143_StatusAfterDetachDuringHandshake(t *testing.T) {
	for _, state := range []string{"down", "abandoning"} {
		t.Run(state, func(t *testing.T) {
			a, views, r, _, h := fixture(t)
			h.before = func() {
				views.Detach()
				r.state = agentruntime.RuntimeStatus{Abandoning: state == "abandoning"}
			}
			st, err := a.Status(t.Context())
			if err != nil || st.State != state || st.Abandoning != r.state.Abandoning || st.ControllerConnected || st.GateOpen || len(st.Peers) != 0 || len(st.Addresses) != 0 {
				t.Fatalf("after detach: %+v, %v", st, err)
			}
		})
	}
}

func TestADR143_StatusTransitionToAbandoningDuringHandshake(t *testing.T) {
	a, _, r, _, h := fixture(t)
	h.before = func() {
		r.state.Abandoning = true
	}
	st, err := a.Status(t.Context())
	if err != nil || st.State != "abandoning" || !st.Abandoning || st.ControllerConnected || st.GateOpen || len(st.Peers) != 0 {
		t.Fatalf("abandoning transition leaked connected state: %+v, %v", st, err)
	}
}
